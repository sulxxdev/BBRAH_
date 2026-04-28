"""
Bug Bounty Agent - Template Engine
Custom vulnerability check templates in YAML format.
Write once, scan everywhere.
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
import json
from pathlib import Path
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Templates are simple Python dicts (YAML-like without needing PyYAML)
# Each template defines: what to send and what to look for


def load_templates(template_dir: str = "") -> list[dict]:
    """Load templates from the templates directory or return built-in ones."""
    templates = []

    # Try loading custom templates from JSON files
    if template_dir:
        tpl_path = Path(template_dir)
        if tpl_path.exists():
            for f in tpl_path.glob("*.json"):
                try:
                    data = json.loads(f.read_text(encoding="utf-8"))
                    if isinstance(data, list):
                        templates.extend(data)
                    elif isinstance(data, dict):
                        templates.append(data)
                except Exception as e:
                    logger.error(f"Failed to load template {f}: {e}")

    # Built-in templates
    builtin = [
        {
            "id": "git-config-exposed",
            "name": "Git Config Exposed",
            "severity": "high",
            "description": "Git configuration file is publicly accessible",
            "requests": [
                {"method": "GET", "path": "/.git/config"}
            ],
            "matchers": [
                {"type": "body_contains", "values": ["[core]", "[remote", "repositoryformatversion"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Block access to .git directory in web server config.",
        },
        {
            "id": "env-file-exposed",
            "name": "Environment File Exposed",
            "severity": "critical",
            "description": "Environment configuration file with secrets is publicly accessible",
            "requests": [
                {"method": "GET", "path": "/.env"}
            ],
            "matchers": [
                {"type": "body_contains", "values": ["DB_PASSWORD", "DB_HOST", "API_KEY", "SECRET_KEY", "APP_KEY"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Block .env files in web server. Never commit .env to version control.",
        },
        {
            "id": "ds-store-exposed",
            "name": "DS_Store File Exposed",
            "severity": "medium",
            "description": "macOS DS_Store file reveals directory structure",
            "requests": [
                {"method": "GET", "path": "/.DS_Store"}
            ],
            "matchers": [
                {"type": "body_contains", "values": ["Bud1"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Remove .DS_Store files. Add to .gitignore.",
        },
        {
            "id": "wp-debug-log",
            "name": "WordPress Debug Log Exposed",
            "severity": "high",
            "description": "WordPress debug.log file is accessible",
            "requests": [
                {"method": "GET", "path": "/wp-content/debug.log"}
            ],
            "matchers": [
                {"type": "body_contains", "values": ["PHP Fatal error", "PHP Warning", "PHP Notice", "Stack trace"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Remove debug.log. Set WP_DEBUG to false in production.",
        },
        {
            "id": "phpinfo-exposed",
            "name": "PHP Info Page Exposed",
            "severity": "medium",
            "description": "phpinfo() page reveals server configuration",
            "requests": [
                {"method": "GET", "path": "/phpinfo.php"},
                {"method": "GET", "path": "/info.php"},
            ],
            "matchers": [
                {"type": "body_contains", "values": ["phpinfo()", "PHP Version", "PHP Credits"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Remove phpinfo files from production servers.",
        },
        {
            "id": "spring-actuator-env",
            "name": "Spring Actuator Environment",
            "severity": "high",
            "description": "Spring Boot actuator /env endpoint reveals environment variables",
            "requests": [
                {"method": "GET", "path": "/actuator/env"},
                {"method": "GET", "path": "/env"},
            ],
            "matchers": [
                {"type": "body_contains", "values": ["activeProfiles", "propertySources", "spring."]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Restrict actuator endpoints. Require authentication.",
        },
        {
            "id": "graphql-introspection",
            "name": "GraphQL Introspection Enabled",
            "severity": "medium",
            "description": "GraphQL introspection is enabled, revealing full API schema",
            "requests": [
                {"method": "POST", "path": "/graphql", "body": '{"query":"{ __schema { types { name } } }"}', "content_type": "application/json"},
            ],
            "matchers": [
                {"type": "body_contains", "values": ["__schema", "__type", "queryType"]},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Disable GraphQL introspection in production.",
        },
        {
            "id": "swagger-exposed",
            "name": "Swagger/OpenAPI Documentation Exposed",
            "severity": "low",
            "description": "API documentation is publicly accessible",
            "requests": [
                {"method": "GET", "path": "/swagger.json"},
                {"method": "GET", "path": "/api/swagger.json"},
                {"method": "GET", "path": "/openapi.json"},
                {"method": "GET", "path": "/v2/api-docs"},
            ],
            "matchers": [
                {"type": "body_contains", "values": ['"swagger":', '"openapi":', '"paths":']},
                {"type": "status", "values": [200]},
            ],
            "remediation": "Restrict API documentation to authenticated users.",
        },
        {
            "id": "cors-wildcard-credentials",
            "name": "CORS Wildcard with Credentials",
            "severity": "high",
            "description": "CORS allows any origin with credentials",
            "requests": [
                {"method": "GET", "path": "/", "headers": {"Origin": "https://evil.com"}},
            ],
            "matchers": [
                {"type": "header_contains", "header": "access-control-allow-origin", "values": ["evil.com"]},
                {"type": "header_contains", "header": "access-control-allow-credentials", "values": ["true"]},
            ],
            "remediation": "Don't reflect arbitrary origins. Use a strict whitelist.",
        },
        {
            "id": "x-powered-by-disclosed",
            "name": "Technology Stack Disclosed",
            "severity": "info",
            "description": "Server reveals technology stack via headers",
            "requests": [
                {"method": "GET", "path": "/"},
            ],
            "matchers": [
                {"type": "header_exists", "headers": ["x-powered-by", "x-aspnet-version", "x-runtime"]},
            ],
            "remediation": "Remove technology disclosure headers. Set server to not reveal version info.",
        },
        {
            "id": "trace-method-enabled",
            "name": "HTTP TRACE Method Enabled",
            "severity": "medium",
            "description": "HTTP TRACE method is enabled, may enable Cross-Site Tracing (XST)",
            "requests": [
                {"method": "TRACE", "path": "/"},
            ],
            "matchers": [
                {"type": "status", "values": [200]},
                {"type": "body_contains", "values": ["TRACE / HTTP"]},
            ],
            "remediation": "Disable TRACE method in web server configuration.",
        },
        {
            "id": "options-method-verbose",
            "name": "Verbose OPTIONS Response",
            "severity": "info",
            "description": "OPTIONS method reveals allowed HTTP methods",
            "requests": [
                {"method": "OPTIONS", "path": "/"},
            ],
            "matchers": [
                {"type": "header_contains", "header": "allow", "values": ["PUT", "DELETE", "TRACE"]},
            ],
            "remediation": "Restrict allowed HTTP methods to only those needed.",
        },
    ]

    return builtin + templates


async def run_template(domain: str, template: dict, client: httpx.AsyncClient) -> Optional[dict]:
    """Run a single template against a target."""
    base_url = f"https://{domain}"
    try:
        await client.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    for request in template.get("requests", []):
        method = request.get("method", "GET").upper()
        path = request.get("path", "/")
        url = f"{base_url}{path}"
        req_headers = {"User-Agent": USER_AGENTS[0]}
        req_headers.update(request.get("headers", {}))

        try:
            if method == "GET":
                resp = await client.get(url, headers=req_headers, follow_redirects=True)
            elif method == "POST":
                ct = request.get("content_type", "application/x-www-form-urlencoded")
                req_headers["Content-Type"] = ct
                resp = await client.post(url, headers=req_headers, content=request.get("body", ""), follow_redirects=True)
            elif method == "TRACE":
                resp = await client.request("TRACE", url, headers=req_headers)
            elif method == "OPTIONS":
                resp = await client.options(url, headers=req_headers)
            else:
                continue

            # Check matchers
            all_matched = True
            for matcher in template.get("matchers", []):
                mtype = matcher["type"]

                if mtype == "status":
                    if resp.status_code not in matcher["values"]:
                        all_matched = False
                        break

                elif mtype == "body_contains":
                    body = resp.content.decode('utf-8', errors='replace')
                    if not any(v in body for v in matcher["values"]):
                        all_matched = False
                        break

                elif mtype == "header_contains":
                    header_val = resp.headers.get(matcher["header"], "").lower()
                    if not any(v.lower() in header_val for v in matcher["values"]):
                        all_matched = False
                        break

                elif mtype == "header_exists":
                    resp_headers_lower = {k.lower() for k in resp.headers}
                    if not any(h.lower() in resp_headers_lower for h in matcher["headers"]):
                        all_matched = False
                        break

            if all_matched:
                return {
                    "template_id": template["id"],
                    "name": template["name"],
                    "severity": template.get("severity", "medium"),
                    "description": template.get("description", ""),
                    "url": url,
                    "method": method,
                    "status_code": resp.status_code,
                    "remediation": template.get("remediation", ""),
                    "matched_at": path,
                }

        except Exception:
            continue

    return None


async def scan_with_templates(domain: str, custom_template_dir: str = "") -> dict:
    """Run all templates against a target."""
    templates = load_templates(custom_template_dir)

    results = {
        "domain": domain,
        "total_templates": len(templates),
        "findings": [],
        "total_findings": 0,
    }

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        async def run_one(tpl):
            async with sem:
                return await run_template(domain, tpl, client)

        findings = await asyncio.gather(*[run_one(t) for t in templates])

    results["findings"] = [f for f in findings if f is not None]
    results["total_findings"] = len(results["findings"])

    return results
