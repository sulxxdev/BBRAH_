"""
Bug Bounty Agent - Technology Detection
Identifies web technologies, frameworks, servers, and CMS from HTTP responses.
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import re
import logging
import random
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)

# Technology fingerprints: header patterns, body patterns, cookie names
TECH_SIGNATURES = {
    # Web Servers
    "Nginx": {"headers": {"server": "nginx"}},
    "Apache": {"headers": {"server": "apache"}},
    "IIS": {"headers": {"server": "microsoft-iis"}},
    "LiteSpeed": {"headers": {"server": "litespeed"}},
    "Cloudflare": {"headers": {"server": "cloudflare"}},
    "Caddy": {"headers": {"server": "caddy"}},

    # CDN / Proxy
    "Cloudflare CDN": {"headers": {"cf-ray": ""}},
    "AWS CloudFront": {"headers": {"x-amz-cf-id": ""}},
    "Fastly": {"headers": {"x-served-by": "cache-"}},
    "Akamai": {"headers": {"x-akamai-transformed": ""}},
    "Vercel": {"headers": {"x-vercel-id": ""}},
    "Netlify": {"headers": {"x-nf-request-id": ""}},

    # CMS
    "WordPress": {"body": ["/wp-content/", "/wp-includes/", "wp-json"]},
    "Drupal": {"body": ["Drupal.settings", "/sites/default/files"]},
    "Joomla": {"body": ["/media/jui/", "/components/com_"]},
    "Ghost": {"body": ["ghost-", "content/images"]},
    "Shopify": {"body": ["cdn.shopify.com", "Shopify.theme"]},
    "Squarespace": {"body": ["squarespace.com", "static.squarespace.com"]},
    "Wix": {"body": ["wix.com", "static.wixstatic.com"]},

    # Frameworks
    "React": {"body": ["__NEXT_DATA__", "react-root", "_reactRootContainer", "react.production"]},
    "Next.js": {"body": ["__NEXT_DATA__", "_next/static"], "headers": {"x-powered-by": "next.js"}},
    "Vue.js": {"body": ["__vue__", "vue.runtime", "vue.global"]},
    "Nuxt.js": {"body": ["__NUXT__", "_nuxt/"]},
    "Angular": {"body": ["ng-version", "ng-app", "angular.js"]},
    "Svelte": {"body": ["__svelte"]},
    "Laravel": {"cookies": ["laravel_session"], "headers": {"x-powered-by": "laravel"}},
    "Django": {"cookies": ["csrftoken", "django"], "headers": {"x-frame-options": "DENY"}},
    "Rails": {"cookies": ["_session_id"], "headers": {"x-powered-by": "phusion passenger"}},
    "Express": {"headers": {"x-powered-by": "express"}},
    "ASP.NET": {"headers": {"x-aspnet-version": "", "x-powered-by": "asp.net"}},
    "Flask": {"headers": {"server": "werkzeug"}},

    # Analytics / Tracking
    "Google Analytics": {"body": ["google-analytics.com", "gtag(", "UA-", "G-"]},
    "Google Tag Manager": {"body": ["googletagmanager.com", "GTM-"]},
    "Facebook Pixel": {"body": ["connect.facebook.net", "fbq("]},
    "Hotjar": {"body": ["hotjar.com", "hj("]},

    # Security
    "reCAPTCHA": {"body": ["google.com/recaptcha", "g-recaptcha"]},
    "hCaptcha": {"body": ["hcaptcha.com", "h-captcha"]},
    "Cloudflare Turnstile": {"body": ["challenges.cloudflare.com/turnstile"]},

    # Hosting hints
    "AWS S3": {"headers": {"server": "amazons3"}},
    "Heroku": {"headers": {"via": "heroku"}},
    "Firebase": {"body": ["firebaseapp.com", "firebase.js"]},
    "Supabase": {"body": ["supabase.co"]},
}


async def detect_tech(url: str) -> dict:
    """
    Detect technologies used by a website.

    Args:
        url: Target URL (with protocol).

    Returns:
        Dictionary with detected technologies, headers, and metadata.
    """
    if not url.startswith("http"):
        url = f"https://{url}"

    detected = []
    raw_headers = {}
    cookies_found = []
    server_info = {}

    try:
        async with httpx.AsyncClient(verify=False) as client:
            response = await client.get(
                url,
                headers={"User-Agent": random.choice(USER_AGENTS)},
                timeout=REQUEST_TIMEOUT,
                follow_redirects=True,
            )

            status = response.status_code
            headers = {k.lower(): v.lower() for k, v in response.headers.items()}
            raw_headers = dict(response.headers)
            body = response.text.lower()
            cookies = {c.name.lower(): c.value for c in response.cookies.jar}
            cookies_found = list(cookies.keys())

            # Server info
            server_info = {
                "status_code": status,
                "final_url": str(response.url),
                "redirected": str(response.url) != url,
                "content_length": len(response.text),
                "content_type": headers.get("content-type", "unknown"),
            }

            # Check each technology signature
            for tech_name, signatures in TECH_SIGNATURES.items():
                found = False

                # Check headers
                if "headers" in signatures:
                    for header_name, header_value in signatures["headers"].items():
                        if header_name in headers:
                            if not header_value or header_value in headers[header_name]:
                                found = True
                                break

                # Check body content
                if not found and "body" in signatures:
                    for pattern in signatures["body"]:
                        if pattern.lower() in body:
                            found = True
                            break

                # Check cookies
                if not found and "cookies" in signatures:
                    for cookie_name in signatures["cookies"]:
                        if cookie_name in cookies:
                            found = True
                            break

                if found:
                    detected.append(tech_name)

            # Extract version info from headers
            powered_by = raw_headers.get("X-Powered-By", "")
            server = raw_headers.get("Server", "")

    except Exception as e:
        logger.error(f"Tech detection failed for {url}: {e}")
        return {
            "url": url,
            "error": str(e)[:200],
            "technologies": [],
            "headers": {},
            "server_info": {},
        }

    return {
        "url": url,
        "technologies": sorted(detected),
        "tech_count": len(detected),
        "server_info": server_info,
        "headers": raw_headers,
        "cookies": cookies_found,
        "powered_by": powered_by,
        "server": server,
    }
