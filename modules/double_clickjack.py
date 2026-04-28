"""
Bug Bounty Agent - DoubleClickjacking Scanner
#6 technique of 2024 — bypasses ALL known clickjacking mitigations including
X-Frame-Options, CSP frame-ancestors, and SameSite cookies.
The attack uses a double-click timing window to swap the top-level window content
between clicks, causing the second click to land on a sensitive action.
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

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# SENSITIVE ACTION PATTERNS
# ──────────────────────────────────────────────

# Endpoints that perform sensitive actions (targets for the second click)
SENSITIVE_ACTIONS = {
    "account_delete": [
        "/account/delete", "/settings/delete", "/user/delete",
        "/api/account/delete", "/api/user/destroy",
    ],
    "password_change": [
        "/account/password", "/settings/password", "/change-password",
        "/api/password/change", "/api/user/password",
    ],
    "email_change": [
        "/account/email", "/settings/email", "/api/user/email",
    ],
    "oauth_authorize": [
        "/oauth/authorize", "/oauth2/authorize", "/authorize",
        "/api/oauth/authorize", "/auth/authorize",
    ],
    "api_key_create": [
        "/settings/tokens", "/settings/api-keys", "/api/tokens/create",
        "/developer/keys", "/api/keys",
    ],
    "admin_action": [
        "/admin/users", "/admin/settings", "/admin/config",
        "/api/admin/users/promote",
    ],
    "two_fa_disable": [
        "/settings/2fa/disable", "/settings/mfa/disable",
        "/api/2fa/disable", "/security/2fa",
    ],
    "session_grant": [
        "/oauth/token", "/api/session/create",
        "/auth/grant", "/api/auth/grant",
    ],
}

# Form actions that indicate sensitive operations
SENSITIVE_FORM_PATTERNS = [
    r'action=["\'][^"\']*(?:delete|remove|destroy|revoke)',
    r'action=["\'][^"\']*(?:password|passwd|pwd)',
    r'action=["\'][^"\']*(?:email|mail)',
    r'action=["\'][^"\']*(?:authorize|grant|approve)',
    r'action=["\'][^"\']*(?:transfer|send|pay)',
    r'action=["\'][^"\']*(?:disable|deactivate)',
    r'data-action=["\'][^"\']*(?:confirm|submit|approve)',
]

# Buttons/links that indicate sensitive clickable elements
SENSITIVE_BUTTON_PATTERNS = [
    r'<button[^>]*>(?:Delete|Remove|Confirm|Approve|Authorize|Disable|Revoke|Grant|Transfer)',
    r'<input[^>]*type=["\']submit["\'][^>]*value=["\'](?:Delete|Remove|Confirm|Approve)',
    r'<a[^>]*(?:data-method=["\'](?:delete|post|put)["\'])',
    r'<button[^>]*data-confirm',
    r'<form[^>]*method=["\']post["\']',
]


# ──────────────────────────────────────────────
# PROTECTION ANALYSIS
# ──────────────────────────────────────────────

def _analyze_clickjack_protection(headers: dict, body: str) -> dict:
    """Analyze what clickjacking protections are in place."""
    protection = {
        "x_frame_options": None,
        "csp_frame_ancestors": None,
        "samesite_cookies": [],
        "has_frame_busting_js": False,
        "double_click_vulnerable": False,
        "protections_present": [],
        "bypassed_by_doubleclickjack": [],
    }

    h = {k.lower(): v for k, v in headers.items()}

    # X-Frame-Options
    xfo = h.get("x-frame-options", "").upper()
    if xfo:
        protection["x_frame_options"] = xfo
        protection["protections_present"].append(f"X-Frame-Options: {xfo}")
        protection["bypassed_by_doubleclickjack"].append("X-Frame-Options (bypassed: attack uses top-level window, not iframe)")

    # CSP frame-ancestors
    csp = h.get("content-security-policy", "")
    fa_match = re.search(r"frame-ancestors\s+([^;]+)", csp)
    if fa_match:
        protection["csp_frame_ancestors"] = fa_match.group(1).strip()
        protection["protections_present"].append(f"CSP frame-ancestors: {protection['csp_frame_ancestors']}")
        protection["bypassed_by_doubleclickjack"].append("CSP frame-ancestors (bypassed: no iframe involved)")

    # SameSite cookies
    set_cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
    for sc in set_cookies:
        sc_lower = sc.lower()
        if "samesite=strict" in sc_lower:
            protection["samesite_cookies"].append("Strict")
            protection["protections_present"].append("SameSite=Strict cookie")
            protection["bypassed_by_doubleclickjack"].append("SameSite=Strict (bypassed: second click is same-site top-level navigation)")
        elif "samesite=lax" in sc_lower:
            protection["samesite_cookies"].append("Lax")
            protection["protections_present"].append("SameSite=Lax cookie")
            protection["bypassed_by_doubleclickjack"].append("SameSite=Lax (bypassed: top-level navigation is Lax-compatible)")
        elif "samesite=none" in sc_lower:
            protection["samesite_cookies"].append("None")

    # JavaScript frame-busting
    frame_bust_patterns = [
        r"if\s*\(\s*(?:top|window\.top|parent|self)\s*[!=]==?\s*(?:window|self)\s*\)",
        r"top\.location\s*[!=]==?\s*(?:self|window)\.location",
        r"window\.frameElement",
        r"document\.referrer.*?parent",
    ]
    for pat in frame_bust_patterns:
        if re.search(pat, body, re.I):
            protection["has_frame_busting_js"] = True
            protection["protections_present"].append("JavaScript frame-busting")
            protection["bypassed_by_doubleclickjack"].append("JS frame-busting (bypassed: no iframe used)")
            break

    # Key insight: DoubleClickjacking works BECAUSE it doesn't use iframes
    # It opens the target in a popup/new window (top-level navigation)
    # The double-click timing swaps the background window between the two clicks
    protection["double_click_vulnerable"] = True  # Almost always true unless specific mitigations exist

    return protection


# ──────────────────────────────────────────────
# SENSITIVE ACTION DETECTION
# ──────────────────────────────────────────────

async def _find_sensitive_actions(client: httpx.AsyncClient, base_url: str, endpoints: list = None) -> list[dict]:
    """Find endpoints with sensitive single-click actions."""
    actions = []

    # Check known sensitive paths
    all_paths = []
    for category, paths in SENSITIVE_ACTIONS.items():
        for path in paths:
            all_paths.append((category, path))

    sem = asyncio.Semaphore(10)

    async def check_path(category: str, path: str):
        async with sem:
            try:
                resp = await client.get(f"{base_url}{path}", timeout=8)
                if resp.status_code < 404:
                    body = resp.content.decode("utf-8", errors="replace")
                    has_form = bool(re.search(r'<form\b', body, re.I))
                    has_button = bool(re.search(r'<button\b|<input[^>]*submit', body, re.I))

                    if has_form or has_button:
                        return {
                            "category": category,
                            "path": path,
                            "status": resp.status_code,
                            "has_form": has_form,
                            "has_button": has_button,
                        }
            except Exception:
                pass
            return None

    tasks = [check_path(cat, path) for cat, path in all_paths]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in results:
        if r and not isinstance(r, Exception):
            actions.append(r)

    # Also check provided endpoints for sensitive form patterns
    if endpoints:
        for ep in endpoints[:20]:
            try:
                resp = await client.get(ep, timeout=8)
                if resp.status_code < 404:
                    body = resp.content.decode("utf-8", errors="replace")
                    for pattern in SENSITIVE_FORM_PATTERNS:
                        if re.search(pattern, body, re.I):
                            parsed = urllib.parse.urlparse(ep)
                            actions.append({
                                "category": "form_action",
                                "path": parsed.path,
                                "status": resp.status_code,
                                "has_form": True,
                                "has_button": True,
                                "pattern_matched": pattern,
                            })
                            break
            except Exception:
                continue

    return actions


# ──────────────────────────────────────────────
# POPUP/WINDOW.OPEN DETECTION
# ──────────────────────────────────────────────

async def _check_popup_restrictions(client: httpx.AsyncClient, base_url: str) -> dict:
    """Check if the target restricts window.open / popup behavior."""
    result = {"popup_restricted": False, "coop_header": None, "evidence": []}

    try:
        resp = await client.get(base_url, timeout=REQUEST_TIMEOUT)
        headers = {k.lower(): v for k, v in resp.headers.items()}

        # Cross-Origin-Opener-Policy
        coop = headers.get("cross-origin-opener-policy", "")
        if coop:
            result["coop_header"] = coop
            if "same-origin" in coop.lower():
                result["popup_restricted"] = True
                result["evidence"].append(f"COOP: {coop} — popup access restricted")
            else:
                result["evidence"].append(f"COOP: {coop} — may not block DoubleClickjacking")

        # Check for popup-blocking CSP
        csp = headers.get("content-security-policy", "")
        if "sandbox" in csp and "allow-popups" not in csp:
            result["popup_restricted"] = True
            result["evidence"].append("CSP sandbox without allow-popups")

    except Exception:
        pass

    return result


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_double_clickjack(domain: str, endpoints: list = None, forms: list = None) -> dict:
    """
    Scan for DoubleClickjacking vulnerabilities.
    This attack bypasses X-Frame-Options, CSP frame-ancestors, and SameSite cookies
    by using a double-click timing window with top-level windows instead of iframes.
    """
    results = {
        "findings": [],
        "tested": 0,
        "protections_analyzed": {},
        "sensitive_actions": [],
        "popup_info": {},
    }

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            resp = await c.get(base_url, headers={"User-Agent": USER_AGENTS[0]})
    except Exception:
        base_url = f"http://{domain}"
        try:
            async with httpx.AsyncClient(verify=False, timeout=8) as c:
                resp = await c.get(base_url)
        except Exception:
            return results

    async with httpx.AsyncClient(
        verify=False,
        follow_redirects=True,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]},
    ) as client:

        # 1. Analyze clickjacking protections
        try:
            resp = await client.get(base_url, timeout=REQUEST_TIMEOUT)
            body = resp.content.decode("utf-8", errors="replace")
            protection = _analyze_clickjack_protection(dict(resp.headers), body)
            results["protections_analyzed"] = protection
            results["tested"] += 1
        except Exception:
            protection = {"protections_present": [], "bypassed_by_doubleclickjack": [], "double_click_vulnerable": True}

        # 2. Check popup restrictions
        popup_info = await _check_popup_restrictions(client, base_url)
        results["popup_info"] = popup_info
        results["tested"] += 1

        # 3. Find sensitive single-click actions
        sensitive_actions = await _find_sensitive_actions(client, base_url, endpoints)
        results["sensitive_actions"] = sensitive_actions
        results["tested"] += len(sensitive_actions) + 1

        # 4. Generate findings
        if protection.get("protections_present") and not popup_info.get("popup_restricted"):
            # Has clickjacking protections but they can be bypassed by DoubleClickjacking
            for action in sensitive_actions:
                severity = "high"
                if action["category"] in ("account_delete", "oauth_authorize", "session_grant"):
                    severity = "critical"

                results["findings"].append({
                    "type": "DoubleClickjacking",
                    "severity": severity,
                    "location": f"{base_url}{action['path']}",
                    "evidence": (
                        f"Sensitive action '{action['category']}' at {action['path']}. "
                        f"Protections bypassed: {', '.join(protection['bypassed_by_doubleclickjack'][:3])}. "
                        f"Attack uses double-click timing with top-level window swap."
                    ),
                    "payload": (
                        f"1) Attacker page opens {base_url}{action['path']} in popup. "
                        f"2) User double-clicks bait button. "
                        f"3) First click: attacker swaps popup to foreground. "
                        f"4) Second click: lands on sensitive button in {action['path']}."
                    ),
                    "remediation": (
                        "Implement Cross-Origin-Opener-Policy: same-origin. "
                        "Add confirmation dialogs (not single-click) for sensitive actions. "
                        "Use CAPTCHA or re-authentication for critical operations."
                    ),
                    "confidence": 75,
                })

            # Even without specific actions found, report the bypass capability
            if not sensitive_actions and protection["bypassed_by_doubleclickjack"]:
                results["findings"].append({
                    "type": "DoubleClickjacking Possible",
                    "severity": "medium",
                    "location": base_url,
                    "evidence": (
                        f"Traditional clickjacking protections present but bypassed by DoubleClickjacking: "
                        f"{', '.join(protection['bypassed_by_doubleclickjack'][:3])}. "
                        f"No COOP header to prevent popup abuse."
                    ),
                    "payload": "DoubleClickjacking uses top-level window, not iframe — all frame-based protections are irrelevant.",
                    "remediation": "Add Cross-Origin-Opener-Policy: same-origin header.",
                    "confidence": 60,
                })

        elif not protection.get("protections_present") and sensitive_actions:
            # No clickjacking protections AND sensitive actions — classic + double
            for action in sensitive_actions[:3]:
                results["findings"].append({
                    "type": "Clickjacking + DoubleClickjacking",
                    "severity": "critical" if action["category"] in ("account_delete", "oauth_authorize") else "high",
                    "location": f"{base_url}{action['path']}",
                    "evidence": (
                        f"NO clickjacking protections. Sensitive action '{action['category']}' at {action['path']}. "
                        f"Vulnerable to both classic clickjacking (iframe) AND DoubleClickjacking (popup)."
                    ),
                    "payload": f"Classic iframe overlay OR double-click timing attack on {action['path']}",
                    "remediation": "Add X-Frame-Options, CSP frame-ancestors, AND COOP: same-origin.",
                    "confidence": 80,
                })

        # 5. If COOP is present but not same-origin, it may still be bypassable
        if popup_info.get("coop_header") and "same-origin" not in popup_info["coop_header"].lower():
            results["findings"].append({
                "type": "Weak COOP (DoubleClickjacking Possible)",
                "severity": "medium",
                "location": base_url,
                "evidence": f"COOP header is '{popup_info['coop_header']}' — not 'same-origin'. Popup access may still work.",
                "payload": "COOP must be 'same-origin' to fully prevent DoubleClickjacking.",
                "remediation": "Set Cross-Origin-Opener-Policy: same-origin.",
                "confidence": 55,
            })

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_double_clickjack(target))
    print(f"Findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
