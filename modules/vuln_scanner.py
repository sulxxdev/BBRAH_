"""
Bug Bounty Agent - Vulnerability Scanner
Checks for common security misconfigurations and exposed files.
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
import random
import uuid
from dataclasses import dataclass, asdict
from typing import Optional

import httpx

from config import (
    REQUEST_TIMEOUT, MAX_CONCURRENT, USER_AGENTS,
    SENSITIVE_PATHS, SECURITY_HEADERS,
)
from modules.base_attack import BaselineManager

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """A single vulnerability or misconfiguration finding."""
    title: str
    severity: str  # critical, high, medium, low, info
    category: str
    description: str
    url: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


async def check_sensitive_path(
    client: httpx.AsyncClient,
    base_url: str,
    path: str,
    sem: asyncio.Semaphore,
    baseline_mgr: 'BaselineManager' = None,   # new param
) -> Optional[Finding]:
    """Check if a sensitive path is accessible with strict verification."""
    async with sem:
        url = f"{base_url.rstrip('/')}{path}"
        try:
            # Get baseline first (if not already)
            baseline = {}
            if baseline_mgr:
                baseline = baseline_mgr.get_baseline(base_url) or {}
            
            response = await client.get(
                url,
                headers={"User-Agent": random.choice(USER_AGENTS)},
                timeout=REQUEST_TIMEOUT,
                follow_redirects=False,
            )
            status = response.status_code
            content = response.text[:500].lower()
            content_length = len(response.text)
            
            # Skip redirects and empty pages
            if status in (301, 302, 303, 307, 308) or (status == 200 and content_length < 50):
                return None
            
            # ---- NEW: Baseline comparison ----
            # If the page looks exactly like the homepage (same length, similar first bytes),
            # it's likely a soft-404 or a catch-all → skip.
            if baseline and status == 200:
                base_len = baseline.get("length", 0)
                base_sample = (baseline.get("body_sample", "") or "").lower()
                if abs(content_length - base_len) < 50 and content[:100] == base_sample[:100]:
                    return None  # probably a generic page
            
            # ---- NEW: Nonce-based verification for critical files ----
            if status == 200 and any(kw in path for kw in [".env", ".git/config", "backup.sql"]):
                # Add a unique marker to the URL to ensure it's not a cached copy
                nonce = uuid.uuid4().hex[:8]
                resp_nonce = await client.get(f"{url}?nonce={nonce}", 
                                              headers={"User-Agent": random.choice(USER_AGENTS)})
                if nonce not in resp_nonce.text:
                    # The response doesn't reflect our nonce → it's likely a static/cached page, not a real file
                    return None

            # ... rest of the existing content checks ...

            # Determine severity and check for real exposure
            if status == 200:
                # .env files
                if ".env" in path and ("=" in content or "password" in content or "secret" in content or "key" in content):
                    return Finding(
                        title=f"Exposed Environment File: {path}",
                        severity="critical",
                        category="sensitive_file",
                        description=f"Environment file accessible at {path}. May contain API keys, passwords, database credentials.",
                        url=url,
                        evidence=f"Status: {status}, Content-Type: {content_type}, Size: {content_length}",
                        remediation="Block access to .env files in web server config. Add to .htaccess or nginx config.",
                    )

                # .git exposure
                if ".git" in path and ("ref:" in content or "[core]" in content or "[remote" in content):
                    return Finding(
                        title=f"Exposed Git Repository: {path}",
                        severity="high",
                        category="sensitive_file",
                        description=f"Git repository data accessible. Attackers can download full source code.",
                        url=url,
                        evidence=f"Status: {status}, Git config detected",
                        remediation="Block access to .git directory. Never deploy .git to production.",
                    )

                # Database dumps
                if any(ext in path for ext in [".sql", "dump", "backup"]):
                    if "insert into" in content or "create table" in content or "drop table" in content:
                        return Finding(
                            title=f"Exposed Database Dump: {path}",
                            severity="critical",
                            category="sensitive_file",
                            description=f"Database dump file accessible. May contain all user data.",
                            url=url,
                            evidence=f"Status: {status}, SQL content detected",
                            remediation="Remove database dumps from web-accessible directories immediately.",
                        )

                # phpinfo
                if "phpinfo" in path and ("php version" in content or "configuration" in content):
                    return Finding(
                        title=f"PHP Info Exposed: {path}",
                        severity="medium",
                        category="info_leak",
                        description=f"phpinfo() page accessible. Reveals server config, PHP version, modules, paths.",
                        url=url,
                        evidence=f"Status: {status}",
                        remediation="Remove phpinfo files from production. Disable phpinfo() in php.ini.",
                    )

                # Admin panels
                if any(kw in path for kw in ["/admin", "/wp-admin", "/wp-login", "/phpmyadmin", "/pma"]):
                    if "login" in content or "password" in content or "username" in content or "sign in" in content:
                        return Finding(
                            title=f"Admin Panel Accessible: {path}",
                            severity="medium",
                            category="admin_panel",
                            description=f"Admin login page found at {path}.",
                            url=url,
                            evidence=f"Status: {status}, Login form detected",
                            remediation="Restrict admin panel access by IP. Use strong auth + 2FA.",
                        )

                # Config files
                if any(ext in path for ext in ["config.php", "config.yml", "config.json"]):
                    if "password" in content or "secret" in content or "database" in content:
                        return Finding(
                            title=f"Exposed Config File: {path}",
                            severity="high",
                            category="sensitive_file",
                            description=f"Configuration file with potential credentials accessible.",
                            url=url,
                            evidence=f"Status: {status}, Sensitive keywords found",
                            remediation="Block access to configuration files. Move outside web root.",
                        )

                # API docs (info leak, not critical)
                if any(kw in path for kw in ["swagger", "openapi", "graphiql", "api/docs"]):
                    if "swagger" in content or "openapi" in content or "graphql" in content or "api" in content:
                        return Finding(
                            title=f"API Documentation Exposed: {path}",
                            severity="low",
                            category="info_leak",
                            description=f"API documentation accessible. Reveals endpoint structure.",
                            url=url,
                            evidence=f"Status: {status}",
                            remediation="Restrict API docs to authenticated users in production.",
                        )

                # Actuator (Spring Boot)
                if "actuator" in path and ("status" in content or "health" in content or "beans" in content):
                    return Finding(
                        title=f"Spring Boot Actuator Exposed: {path}",
                        severity="high",
                        category="info_leak",
                        description=f"Spring Boot actuator endpoints accessible. May reveal env vars, beans, health info.",
                        url=url,
                        evidence=f"Status: {status}",
                        remediation="Restrict actuator endpoints. Require authentication.",
                    )

                # Package files
                if path in ["/package.json", "/composer.json"]:
                    if "dependencies" in content or "require" in content:
                        return Finding(
                            title=f"Package Manifest Exposed: {path}",
                            severity="low",
                            category="info_leak",
                            description=f"Package manifest accessible. Reveals dependencies and versions.",
                            url=url,
                            evidence=f"Status: {status}",
                            remediation="Block access to package manifest files.",
                        )

                # Docker files
                if path in ["/Dockerfile", "/docker-compose.yml", "/.dockerenv"]:
                    return Finding(
                        title=f"Docker Config Exposed: {path}",
                        severity="medium",
                        category="sensitive_file",
                        description=f"Docker configuration accessible. May reveal infrastructure details.",
                        url=url,
                        evidence=f"Status: {status}",
                        remediation="Remove Docker files from web-accessible directories.",
                    )

            # 403 on sensitive paths = exists but protected (info)
            if status == 403 and any(kw in path for kw in [".git", ".env", "admin", "phpmyadmin"]):
                return Finding(
                    title=f"Protected Path Detected: {path}",
                    severity="info",
                    category="recon",
                    description=f"Path exists but returns 403 Forbidden. Confirms presence of {path}.",
                    url=url,
                    evidence=f"Status: {status}",
                    remediation="Consider returning 404 instead of 403 to avoid information leakage.",
                )

            return None

        except Exception:
            return None


async def check_security_headers(url: str) -> list[Finding]:
    """Check for missing or misconfigured security headers."""
    findings = []

    try:
        async with httpx.AsyncClient(verify=False) as client:
            response = await client.get(
                url,
                headers={"User-Agent": USER_AGENTS[0]},
                timeout=REQUEST_TIMEOUT,
                follow_redirects=True,
            )

            headers = {k.lower(): v for k, v in response.headers.items()}

            for header_name, config in SECURITY_HEADERS.items():
                header_lower = header_name.lower()
                if header_lower not in headers:
                    if config["required"]:
                        findings.append(Finding(
                            title=f"Missing Security Header: {header_name}",
                            severity=config["severity"],
                            category="security_header",
                            description=config["description"],
                            url=url,
                            evidence=f"Header '{header_name}' not present in response",
                            remediation=f"Add {header_name} header to server response.",
                        ))

            # Check for information leaking headers
            info_headers = ["x-powered-by", "server", "x-aspnet-version", "x-debug"]
            for h in info_headers:
                if h in headers and headers[h]:
                    findings.append(Finding(
                        title=f"Information Disclosure: {h}",
                        severity="info",
                        category="info_leak",
                        description=f"Header '{h}: {headers[h]}' reveals technology information.",
                        url=url,
                        evidence=f"{h}: {headers[h]}",
                        remediation=f"Remove or obfuscate the {h} header.",
                    ))

            # CORS check
            if "access-control-allow-origin" in headers:
                origin = headers["access-control-allow-origin"]
                if origin == "*":
                    findings.append(Finding(
                        title="CORS Wildcard Misconfiguration",
                        severity="medium",
                        category="cors",
                        description="Access-Control-Allow-Origin is set to '*'. Any website can make requests.",
                        url=url,
                        evidence=f"Access-Control-Allow-Origin: {origin}",
                        remediation="Restrict CORS to specific trusted origins.",
                    ))

    except Exception as e:
        logger.error(f"Security header check failed: {e}")

    return findings


async def check_cors_reflection(url: str) -> Optional[Finding]:
    """Check if CORS origin is reflected back (dangerous misconfiguration)."""
    try:
        evil_origin = "https://evil-attacker.com"
        async with httpx.AsyncClient(verify=False) as client:
            response = await client.get(
                url,
                headers={
                    "User-Agent": USER_AGENTS[0],
                    "Origin": evil_origin,
                },
                timeout=REQUEST_TIMEOUT,
                follow_redirects=True,
            )

            acao = response.headers.get("Access-Control-Allow-Origin", "")
            if evil_origin in acao:
                return Finding(
                    title="CORS Origin Reflection",
                    severity="high",
                    category="cors",
                    description="Server reflects the Origin header in Access-Control-Allow-Origin. Any domain can make authenticated requests.",
                    url=url,
                    evidence=f"Sent Origin: {evil_origin}, Got ACAO: {acao}",
                    remediation="Never reflect the Origin header. Whitelist specific trusted origins.",
                )
    except Exception:
        pass

    return None


async def scan_vulnerabilities(target: str) -> dict:
    """
    Run full vulnerability scan on a target.

    Args:
        target: Target domain or URL.

    Returns:
        Dictionary with all findings categorized by severity.
    """
    if not target.startswith("http"):
        base_url = f"https://{target}"
    else:
        base_url = target

    logger.info(f"Starting vulnerability scan: {base_url}")
    findings: list[Finding] = []

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # 1. Check sensitive paths
    baseline_mgr = BaselineManager()
    async with httpx.AsyncClient(verify=False) as client:
        # Record baseline first
        await baseline_mgr.record_baseline(client, base_url)
        
        path_tasks = [
            check_sensitive_path(client, base_url, path, sem, baseline_mgr)
            for path in SENSITIVE_PATHS
        ]
        path_results = await asyncio.gather(*path_tasks)
        for r in path_results:
            if r:
                findings.append(r)

    # 2. Check security headers
    header_findings = await check_security_headers(base_url)
    findings.extend(header_findings)

    # 3. Check CORS reflection
    cors_finding = await check_cors_reflection(base_url)
    if cors_finding:
        findings.append(cors_finding)

    # Categorize by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f.severity, 5))

    severity_counts = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    return {
        "target": base_url,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": [f.to_dict() for f in findings],
        "critical": [f.to_dict() for f in findings if f.severity == "critical"],
        "high": [f.to_dict() for f in findings if f.severity == "high"],
        "medium": [f.to_dict() for f in findings if f.severity == "medium"],
        "low": [f.to_dict() for f in findings if f.severity == "low"],
        "info": [f.to_dict() for f in findings if f.severity == "info"],
    }
