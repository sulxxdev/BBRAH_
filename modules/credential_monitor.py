"""
Bug Bounty Agent - Passive Credential/Secret Monitor
Scans HTTP responses, JavaScript files, HTML comments, and error pages
for leaked credentials, API keys, tokens, and sensitive data.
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

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# SECRET PATTERNS (regex + metadata)
# ──────────────────────────────────────────────

SECRET_PATTERNS = [
    # AWS
    {"name": "AWS Access Key", "regex": r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", "severity": "critical"},
    {"name": "AWS Secret Key", "regex": r"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})", "severity": "critical"},
    {"name": "AWS MWS Key", "regex": r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "severity": "critical"},
    # Google
    {"name": "Google API Key", "regex": r"AIza[0-9A-Za-z\\-_]{35}", "severity": "high"},
    {"name": "Google OAuth ID", "regex": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", "severity": "high"},
    {"name": "Google Cloud Key", "regex": r"(?:GOOG|goog)[A-Za-z0-9_\\-]{20,}", "severity": "high"},
    # GitHub
    {"name": "GitHub Token", "regex": r"ghp_[0-9a-zA-Z]{36}", "severity": "critical"},
    {"name": "GitHub OAuth", "regex": r"gho_[0-9a-zA-Z]{36}", "severity": "critical"},
    {"name": "GitHub PAT", "regex": r"github_pat_[0-9a-zA-Z_]{82}", "severity": "critical"},
    {"name": "GitHub App Token", "regex": r"ghu_[0-9a-zA-Z]{36}", "severity": "high"},
    # Stripe
    {"name": "Stripe Secret Key", "regex": r"sk_live_[0-9a-zA-Z]{24,}", "severity": "critical"},
    {"name": "Stripe Publishable", "regex": r"pk_live_[0-9a-zA-Z]{24,}", "severity": "medium"},
    {"name": "Stripe Restricted", "regex": r"rk_live_[0-9a-zA-Z]{24,}", "severity": "critical"},
    # Slack
    {"name": "Slack Token", "regex": r"xox[bpors]-[0-9a-zA-Z-]{10,}", "severity": "critical"},
    {"name": "Slack Webhook", "regex": r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+", "severity": "high"},
    # Firebase
    {"name": "Firebase Key", "regex": r"(?:firebase|FIREBASE)[A-Za-z0-9_]*\s*[:=]\s*['\"]([A-Za-z0-9_\\-]{20,})['\"]", "severity": "high"},
    # Twilio
    {"name": "Twilio API Key", "regex": r"SK[0-9a-fA-F]{32}", "severity": "high"},
    {"name": "Twilio Account SID", "regex": r"AC[0-9a-fA-F]{32}", "severity": "medium"},
    # SendGrid
    {"name": "SendGrid Key", "regex": r"SG\.[0-9A-Za-z\\-_]{22}\.[0-9A-Za-z\\-_]{43}", "severity": "critical"},
    # Mailgun
    {"name": "Mailgun Key", "regex": r"key-[0-9a-zA-Z]{32}", "severity": "high"},
    # Heroku
    {"name": "Heroku API Key", "regex": r"(?:heroku.*?)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "severity": "high"},
    # Discord
    {"name": "Discord Token", "regex": r"(?:discord|DISCORD)[A-Za-z0-9_]*\s*[:=]\s*['\"]([A-Za-z0-9_\\-]{24}\.[A-Za-z0-9_\\-]{6}\.[A-Za-z0-9_\\-]{27})['\"]", "severity": "critical"},
    {"name": "Discord Webhook", "regex": r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", "severity": "high"},
    # Generic patterns
    {"name": "Private Key", "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "severity": "critical"},
    {"name": "JWT Token", "regex": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "severity": "high"},
    {"name": "Bearer Token", "regex": r"[Bb]earer\s+[A-Za-z0-9_\\-\\.]{20,}", "severity": "high"},
    {"name": "Basic Auth", "regex": r"[Bb]asic\s+[A-Za-z0-9+/=]{20,}", "severity": "high"},
    {"name": "Database URL", "regex": r"(?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^\s'\"<>]{10,}", "severity": "critical"},
    {"name": "SSH Password", "regex": r"sshpass\s+-p\s*['\"]?([^\s'\"]+)", "severity": "critical"},
    # API keys (generic)
    {"name": "Generic API Key", "regex": r"(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\\-]{16,})['\"]?", "severity": "high"},
    {"name": "Generic Secret", "regex": r"(?:secret[_-]?key|client[_-]?secret|app[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\\-]{16,})['\"]?", "severity": "high"},
    {"name": "Generic Password", "regex": r"(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{4,50})['\"]", "severity": "high"},
    {"name": "Generic Token", "regex": r"(?:access[_-]?token|auth[_-]?token|session[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\\-\\.]{20,})['\"]?", "severity": "high"},
    # Sensitive endpoints in JS
    {"name": "Internal URL", "regex": r"(?:https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(?::\d+)?[/\w.-]*)", "severity": "medium"},
    {"name": "S3 Bucket", "regex": r"(?:[a-z0-9.-]+\.s3\.amazonaws\.com|s3://[a-z0-9.-]+)", "severity": "medium"},
    # Email addresses (for social engineering / info disclosure)
    {"name": "Email Address", "regex": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "severity": "low"},
]

# False positive filters
FALSE_POSITIVE_VALUES = {
    "example", "test", "your-api-key", "xxx", "placeholder",
    "YOUR_API_KEY", "INSERT_KEY_HERE", "changeme", "password",
    "TODO", "FIXME", "dummy", "sample", "demo",
    "undefined", "null", "none", "false", "true",
}


def _is_false_positive(value: str) -> bool:
    """Check if a detected secret is likely a false positive."""
    val_lower = value.lower().strip("'\" ")
    if val_lower in FALSE_POSITIVE_VALUES:
        return True
    if len(set(val_lower)) <= 3:  # Very low entropy
        return True
    if val_lower.startswith("http://example") or val_lower.startswith("https://example"):
        return True
    if "test" in val_lower and len(val_lower) < 20:
        return True
    return False


def _scan_content(content: str, source: str) -> list[dict]:
    """Scan content for secrets and credentials."""
    findings = []
    seen = set()

    for pattern_info in SECRET_PATTERNS:
        matches = re.finditer(pattern_info["regex"], content, re.I)
        for match in matches:
            value = match.group(1) if match.lastindex else match.group(0)
            value = value.strip()

            if not value or len(value) < 4:
                continue

            dedup_key = f"{pattern_info['name']}:{value[:30]}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            if _is_false_positive(value):
                continue

            # Truncate displayed value for safety
            display_value = value[:20] + "..." if len(value) > 20 else value

            findings.append({
                "type": f"Leaked {pattern_info['name']}",
                "severity": pattern_info["severity"],
                "location": source,
                "evidence": f"Found {pattern_info['name']}: {display_value}",
                "payload": value[:50],
                "remediation": (
                    f"Remove {pattern_info['name']} from client-side code. "
                    "Rotate the credential immediately. Use environment variables."
                ),
                "confidence": 75,
            })

    return findings


def _scan_html_comments(content: str, source: str) -> list[dict]:
    """Scan HTML comments for sensitive information."""
    findings = []
    comments = re.findall(r"<!--(.*?)-->", content, re.DOTALL)

    sensitive_patterns = [
        (r"(?:password|passwd|pwd)\s*[:=]", "Password in Comment"),
        (r"(?:api[_-]?key|secret|token)\s*[:=]", "Secret in Comment"),
        (r"TODO.*(?:auth|security|fix|hack|vuln)", "Security TODO"),
        (r"(?:admin|root|debug|test)\s*(?:user|pass|cred)", "Debug Credentials"),
        (r"(?:mysql|postgres|redis|mongo)://", "Database URL in Comment"),
        (r"(?:BEGIN.*PRIVATE KEY|ssh-rsa)", "Private Key in Comment"),
    ]

    for comment in comments:
        comment = comment.strip()
        if len(comment) < 5:
            continue

        for pattern, finding_type in sensitive_patterns:
            if re.search(pattern, comment, re.I):
                findings.append({
                    "type": finding_type,
                    "severity": "medium",
                    "location": source,
                    "evidence": f"HTML comment contains sensitive data: {comment[:80]}...",
                    "payload": comment[:100],
                    "remediation": "Remove sensitive HTML comments before deployment.",
                    "confidence": 60,
                })
                break

    return findings


def _scan_error_page(content: str, status_code: int, source: str) -> list[dict]:
    """Scan error pages for information disclosure."""
    findings = []

    if status_code < 400:
        return findings

    disclosure_patterns = [
        (r"(?:stack\s*trace|traceback|at\s+\w+\.\w+\()", "Stack Trace Disclosure", "medium"),
        (r"(?:mysql|postgres|sqlite|oracle|mssql)\s*(?:error|exception)", "Database Error Disclosure", "medium"),
        (r"(?:PHP (?:Fatal|Warning|Notice|Parse) error)", "PHP Error Disclosure", "medium"),
        (r"(?:Microsoft .NET Framework|ASP\.NET)", "Framework Version Disclosure", "low"),
        (r"(?:Apache/[\d.]+|nginx/[\d.]+|IIS/[\d.]+)", "Server Version Disclosure", "low"),
        (r"(?:X-Powered-By|Server:.*[\d.]+)", "Server Header Disclosure", "info"),
        (r"/(?:var|home|usr|opt|etc)/\w+/\w+", "File Path Disclosure", "low"),
        (r"[A-Z]:\\(?:Users|Windows|Program)", "Windows Path Disclosure", "low"),
    ]

    for pattern, finding_type, severity in disclosure_patterns:
        if re.search(pattern, content, re.I):
            match = re.search(pattern, content, re.I)
            findings.append({
                "type": finding_type,
                "severity": severity,
                "location": source,
                "evidence": f"Error page ({status_code}) discloses: {match.group(0)[:80]}",
                "payload": f"Status {status_code}",
                "remediation": "Configure custom error pages. Disable debug mode in production.",
                "confidence": 70,
            })

    return findings


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_credentials(domain: str, endpoints: list = None, js_files: list = None) -> dict:
    """
    Full passive credential/secret monitoring scan.
    Checks HTML pages, JavaScript files, error pages, and HTML comments.
    """
    results = {"findings": [], "tested": 0, "secrets_found": 0}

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

        # 1. Scan main page
        try:
            resp = await client.get(base_url, timeout=REQUEST_TIMEOUT)
            body = resp.content.decode("utf-8", errors="replace")

            page_secrets = _scan_content(body, base_url)
            results["findings"].extend(page_secrets)

            comment_findings = _scan_html_comments(body, base_url)
            results["findings"].extend(comment_findings)
            results["tested"] += 1
        except Exception:
            pass

        # 2. Scan endpoints
        if endpoints:
            for ep in endpoints[:20]:
                try:
                    resp = await client.get(ep, timeout=8)
                    body = resp.content.decode("utf-8", errors="replace")

                    ep_secrets = _scan_content(body, ep)
                    results["findings"].extend(ep_secrets)

                    if resp.status_code >= 400:
                        error_findings = _scan_error_page(body, resp.status_code, ep)
                        results["findings"].extend(error_findings)

                    results["tested"] += 1
                except Exception:
                    continue

        # 3. Scan JavaScript files (highest value — most secrets live here)
        if js_files:
            sem = asyncio.Semaphore(10)

            async def scan_js(js_url: str):
                async with sem:
                    try:
                        if not js_url.startswith("http"):
                            js_url = f"{base_url}/{js_url.lstrip('/')}"
                        resp = await client.get(js_url, timeout=10)
                        js_content = resp.content.decode("utf-8", errors="replace")

                        # Limit to first 200KB per file
                        js_secrets = _scan_content(js_content[:200000], js_url)
                        return js_secrets
                    except Exception:
                        return []

            tasks = [scan_js(js) for js in js_files[:30]]
            js_results = await asyncio.gather(*tasks, return_exceptions=True)

            for jr in js_results:
                if jr and not isinstance(jr, Exception):
                    results["findings"].extend(jr)
                results["tested"] += 1

        # 4. Scan common sensitive paths for error-based disclosure
        error_paths = [
            "/api/nonexistent404test",
            "/admin",
            "/debug",
            "/trace",
            "/env",
            "/%00",
            "/test.php",
            "/undefined",
        ]

        for path in error_paths:
            try:
                resp = await client.get(f"{base_url}{path}", timeout=6)
                if resp.status_code >= 400:
                    body = resp.content.decode("utf-8", errors="replace")
                    error_findings = _scan_error_page(body, resp.status_code, f"{base_url}{path}")
                    results["findings"].extend(error_findings)
                results["tested"] += 1
            except Exception:
                continue

    results["secrets_found"] = len([f for f in results["findings"] if "Leaked" in f["type"]])
    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_credentials(target))
    print(f"Findings: {len(result['findings'])}, Secrets: {result['secrets_found']}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
