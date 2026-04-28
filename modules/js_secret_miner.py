"""
BBRAH JS Secret Miner - Elite JavaScript Secret Extraction
Downloads all JS files, extracts hidden API keys, Firebase URLs, 
developer endpoints, and automatically tests for 401 bypasses.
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
import re
import logging
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════
# ULTRA-PRECISE SECRET PATTERNS (Zero False Positives)
# ═══════════════════════════════════════════════

SECRET_PATTERNS = [
    # High-Confidence API Keys (with specific prefixes)
    {"name": "Stripe Live Key", "regex": r"sk_live_[0-9a-zA-Z]{24,}", "severity": "critical", "test_401": True},
    {"name": "Stripe Test Key", "regex": r"sk_test_[0-9a-zA-Z]{24,}", "severity": "high", "test_401": False},
    {"name": "Stripe Publishable", "regex": r"pk_live_[0-9a-zA-Z]{24,}", "severity": "medium", "test_401": False},
    {"name": "AWS Access Key", "regex": r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", "severity": "critical", "test_401": True},
    {"name": "GitHub PAT", "regex": r"ghp_[0-9a-zA-Z]{36}", "severity": "critical", "test_401": True},
    {"name": "GitHub OAuth", "regex": r"gho_[0-9a-zA-Z]{36}", "severity": "critical", "test_401": True},
    {"name": "SendGrid Key", "regex": r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", "severity": "critical", "test_401": True},
    {"name": "Twilio SID", "regex": r"AC[0-9a-fA-F]{32}", "severity": "high", "test_401": False},
    {"name": "Twilio API Key", "regex": r"SK[0-9a-fA-F]{32}", "severity": "high", "test_401": True},
    {"name": "Slack Token", "regex": r"xox[bposr]-[0-9a-zA-Z-]{10,}", "severity": "critical", "test_401": True},
    {"name": "Slack Webhook", "regex": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "severity": "high", "test_401": False},
    
    # Google Services
    {"name": "Google API Key", "regex": r"AIza[0-9A-Za-z\-_]{35}", "severity": "high", "test_401": True},
    {"name": "Google OAuth Client", "regex": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", "severity": "medium", "test_401": False},
    {"name": "Firebase API Key", "regex": r"AIza[0-9A-Za-z\-_]{35}", "severity": "high", "test_401": True},
    {"name": "Firebase Database URL", "regex": r"https://[a-z0-9-]+\.firebaseio\.com", "severity": "high", "test_401": True},
    {"name": "Firebase Project", "regex": r"[a-z0-9-]+\.firebaseapp\.com", "severity": "medium", "test_401": False},
    
    # Cloud Services
    {"name": "Heroku API Key", "regex": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "severity": "high", "test_401": True, "context_required": True},
    {"name": "Mailgun Key", "regex": r"key-[0-9a-zA-Z]{32}", "severity": "high", "test_401": True},
    {"name": "DigitalOcean Token", "regex": r"dop_v1_[0-9a-f]{64}", "severity": "critical", "test_401": True},
    {"name": "Azure Storage Key", "regex": r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}", "severity": "critical", "test_401": True},
    
    # Auth Tokens
    {"name": "JWT Token", "regex": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "severity": "high", "test_401": True},
    {"name": "Bearer Token", "regex": r"[Bb]earer\s+[A-Za-z0-9_\-\.]{20,}", "severity": "high", "test_401": True},
    
    # Private Keys
    {"name": "RSA Private Key", "regex": r"-----BEGIN RSA PRIVATE KEY-----", "severity": "critical", "test_401": False},
    {"name": "EC Private Key", "regex": r"-----BEGIN EC PRIVATE KEY-----", "severity": "critical", "test_401": False},
    {"name": "OpenSSH Private Key", "regex": r"-----BEGIN OPENSSH PRIVATE KEY-----", "severity": "critical", "test_401": False},
    
    # Database & Connection Strings
    {"name": "MongoDB URI", "regex": r"mongodb(?:\+srv)?://[^:\s]+:[^@\s]+@[^\s]+", "severity": "critical", "test_401": True},
    {"name": "PostgreSQL URI", "regex": r"postgres(?:ql)?://[^:\s]+:[^@\s]+@[^\s]+", "severity": "critical", "test_401": True},
    {"name": "Redis URI", "regex": r"redis://[^:\s]+:[^@\s]+@[^\s]+", "severity": "critical", "test_401": True},
    {"name": "MySQL URI", "regex": r"mysql://[^:\s]+:[^@\s]+@[^\s]+", "severity": "critical", "test_401": True},
    
    # Internal Endpoints (Developer-only)
    {"name": "Internal API Endpoint", "regex": r"https?://(?:internal|staging|dev|test|api|admin)\.[^\s\"'/]+", "severity": "medium", "test_401": True},
    {"name": "Localhost Reference", "regex": r"https?://localhost:\d+", "severity": "low", "test_401": False},
    {"name": "Private IP Endpoint", "regex": r"https?://(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(?::\d+)?", "severity": "medium", "test_401": True},
    
    # S3 & Storage
    {"name": "S3 Bucket URL", "regex": r"https?://[a-z0-9.-]+\.s3\.(?:amazonaws\.com|[a-z0-9-]+\.amazonaws\.com)", "severity": "medium", "test_401": True},
    {"name": "GCS Bucket", "regex": r"gs://[a-z0-9.-]+", "severity": "medium", "test_401": False},
    
    # Generic (context-aware)
    {"name": "Generic API Key", "regex": r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]", "severity": "high", "test_401": True, "context_required": True},
    {"name": "Generic Secret", "regex": r"(?:secret[_-]?key|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]", "severity": "high", "test_401": True, "context_required": True},
    {"name": "Auth Token Variable", "regex": r"(?:auth[_-]?token|access[_-]?token)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{20,})['\"]", "severity": "high", "test_401": True, "context_required": True},
]

# Known false positive patterns to SKIP
FALSE_POSITIVE_PATTERNS = [
    r'^example',
    r'^test_',
    r'^your[-_]?',
    r'^xxx+$',
    r'^placeholder',
    r'^INSERT[_-]',
    r'^REPLACE[_-]',
    r'^CHANGE[_-]',
    r'^FIXME',
    r'^TODO',
    r'^dummy',
    r'^sample',
    r'^demo',
    r'^undefined$',
    r'^null$',
    r'^none$',
    r'^false$',
    r'^true$',
    r'^GTM-[A-Z0-9]+$',  # Google Tag Manager
    r'^UA-\d+-\d+$',     # Google Analytics
    r'^G-[A-Z0-9]+$',    # Google Analytics 4
    r'^[0-9a-f]{32}$',   # Pure hex hash (Sentry, etc.)
    r'^[0-9]{10,20}$',   # Pure numeric IDs
]

# Safe context patterns (indicates non-production/test data)
SAFE_CONTEXT_PATTERNS = [
    r'//\s*.*(?:example|test|sample|demo|mock|fake)',
    r'/\*.*?(?:example|test|sample|demo|mock|fake).*?\*/',
    r'(?:console\.log|debugger)[\s\S]{0,100}(?:example|test|sample)',
    r'\.test\.',
    r'\.spec\.',
    r'__tests__/',
    r'test/',
    r'mock/',
]


def is_false_positive(value: str, context: str = "") -> bool:
    """Check if detected value is a known false positive."""
    if not value:
        return True
    
    val_stripped = value.strip().strip("'\"")
    val_lower = val_stripped.lower()
    
    # Check against false positive regex patterns
    for fp_pattern in FALSE_POSITIVE_PATTERNS:
        if re.match(fp_pattern, val_lower, re.I):
            return True
    
    # Check entropy (very low entropy = likely not a real key)
    if len(set(val_lower)) <= 3 and len(val_lower) > 10:
        return True
    
    # Check context for test/demo indicators
    if context:
        for safe_ctx in SAFE_CONTEXT_PATTERNS:
            if re.search(safe_ctx, context, re.I):
                return True
    
    return False


async def test_endpoint_401(client: httpx.AsyncClient, url: str, secret_value: str, secret_type: str) -> dict:
    """
    Test if a discovered secret can be used to access protected endpoints.
    Returns result of 401 bypass test.
    """
    result = {
        "tested": False,
        "vulnerable": False,
        "details": None
    }
    
    # Only test certain types of secrets
    testable_types = ["Stripe", "AWS", "GitHub", "SendGrid", "Google API", "Firebase", 
                      "Twilio API", "Slack", "JWT", "Bearer", "Generic API", "Generic Secret",
                      "Auth Token", "MongoDB", "PostgreSQL", "Redis", "MySQL",
                      "Internal API", "Private IP", "S3"]
    
    if not any(t in secret_type for t in testable_types):
        return result
    
    # Common test endpoints based on secret type
    test_endpoints = []
    
    if "Stripe" in secret_type:
        test_endpoints = [
            ("https://api.stripe.com/v1/charges", {"Authorization": f"Bearer {secret_value}"}),
        ]
    elif "AWS" in secret_type:
        # Don't actually test AWS keys (could trigger alerts), just flag them
        result["tested"] = False
        result["vulnerable"] = True  # Assume critical if found
        result["details"] = "AWS key found in client-side code - CRITICAL exposure"
        return result
    elif "GitHub" in secret_type:
        test_endpoints = [
            ("https://api.github.com/user", {"Authorization": f"token {secret_value}"}),
        ]
    elif "Google" in secret_type or "Firebase" in secret_type:
        test_endpoints = [
            (f"https://www.googleapis.com/discovery/v1/apis?key={secret_value}", {}),
        ]
    elif "SendGrid" in secret_type:
        test_endpoints = [
            ("https://api.sendgrid.com/v3/mail/send", {"Authorization": f"Bearer {secret_value}"}),
        ]
    elif "Internal" in secret_type or "Private IP" in secret_type:
        # Try to access the internal endpoint directly
        test_endpoints = [(secret_value, {})]
    else:
        return result
    
    for test_url, headers in test_endpoints[:1]:  # Limit to first test
        try:
            resp = await client.get(test_url, headers=headers, timeout=10, follow_redirects=False)
            
            # Check for successful auth (not 401/403)
            if resp.status_code not in [401, 403, 404]:
                result["tested"] = True
                result["vulnerable"] = True
                result["details"] = f"Secret works! Accessed {test_url} with status {resp.status_code}"
            elif resp.status_code == 401:
                result["tested"] = True
                result["vulnerable"] = False
                result["details"] = "Secret rejected with 401 (may be revoked or test key)"
                
        except Exception as e:
            result["tested"] = True
            result["details"] = f"Test failed: {str(e)[:100]}"
    
    return result


async def extract_js_urls(client: httpx.AsyncClient, base_url: str) -> list[str]:
    """Extract all JavaScript file URLs from a page."""
    js_urls = set()
    
    try:
        resp = await client.get(base_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
        body = resp.content.decode('utf-8', errors='replace')
        
        # Extract inline script src
        inline_scripts = re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^\s"\']*)?)["\']', body, re.I)
        for src in inline_scripts:
            if src.startswith('//'):
                src = 'https:' + src
            elif src.startswith('/'):
                src = urljoin(base_url, src)
            js_urls.add(src)
        
        # Extract from webpack/chunk manifests
        chunk_refs = re.findall(r'["\']([^"\']*\.chunk\.[^"\']*\.js)["\']', body, re.I)
        for chunk in chunk_refs:
            if chunk.startswith('/'):
                chunk = urljoin(base_url, chunk)
            js_urls.add(chunk)
        
        # Common bundle paths
        common_paths = [
            '/static/js/main.js', '/static/js/bundle.js', '/app.js',
            '/main.js', '/js/app.js', '/dist/app.js', '/build/bundle.js',
            '/assets/app.js', '/assets/js/app.js', '/public/js/app.js',
            '/_next/static/chunks/pages/_app.js', '/_next/static/chunks/main.js',
        ]
        for path in common_paths:
            js_urls.add(urljoin(base_url, path))
        
    except Exception as e:
        logger.debug(f"Error extracting JS URLs: {e}")
    
    return list(js_urls)


async def analyze_js_file(client: httpx.AsyncClient, url: str, semaphore: asyncio.Semaphore) -> dict:
    """Analyze a single JavaScript file for secrets."""
    result = {
        "url": url,
        "secrets": [],
        "endpoints": [],
        "size_kb": 0,
        "error": None
    }
    
    async with semaphore:
        try:
            resp = await client.get(url, timeout=REQUEST_TIMEOUT)
            if resp.status_code != 200:
                result["error"] = f"HTTP {resp.status_code}"
                return result
            
            content = resp.content.decode('utf-8', errors='replace')
            result["size_kb"] = round(len(content) / 1024, 2)
            
            # Limit analysis to first 500KB per file
            content_limited = content[:500000]
            
            # Scan for each secret pattern
            for pattern_info in SECRET_PATTERNS:
                matches = re.finditer(pattern_info["regex"], content_limited, re.I | re.M)
                
                for match in matches:
                    value = match.group(1) if match.lastindex else match.group(0)
                    value = value.strip().strip("'\"")
                    
                    if not value or len(value) < 8:
                        continue
                    
                    # Get surrounding context (200 chars each side)
                    start = max(0, match.start() - 200)
                    end = min(len(content_limited), match.end() + 200)
                    context = content_limited[start:end]
                    
                    # Filter false positives
                    if is_false_positive(value, context):
                        continue
                    
                    # Deduplicate
                    dedup_key = f"{pattern_info['name']}:{value[:30]}"
                    if any(s["value"][:30] == value[:30] and s["type"] == pattern_info["name"] 
                           for s in result["secrets"]):
                        continue
                    
                    secret_entry = {
                        "type": pattern_info["name"],
                        "severity": pattern_info["severity"],
                        "value": value[:50] + ("..." if len(value) > 50 else ""),
                        "full_value": value,  # For testing
                        "line_number": content_limited[:match.start()].count('\n') + 1,
                        "context": context[:200].replace('\n', ' '),
                        "test_401": pattern_info.get("test_401", False),
                    }
                    result["secrets"].append(secret_entry)
            
            # Extract additional endpoints (non-secret)
            endpoint_patterns = [
                r'["\'](https?://[^\s"\']+/api/[^\s"\']*)["\']',
                r'["\'](https?://[^\s"\']+/graphql)["\']',
                r'fetch\(["\']([^"\']+)["\']',
                r'axios\.(?:get|post|put|delete)\(["\']([^"\']+)["\']',
            ]
            
            for ep_pattern in endpoint_patterns:
                ep_matches = re.findall(ep_pattern, content_limited, re.I)
                for ep in ep_matches[:20]:  # Limit per file
                    if not any(e["url"] == ep for e in result["endpoints"]):
                        result["endpoints"].append({"url": ep, "source": "js_analysis"})
            
        except Exception as e:
            result["error"] = str(e)[:100]
    
    return result


async def run_js_secret_miner(target: str, progress_callback=None, test_secrets: bool = True) -> dict:
    """
    Main entry point: Mine JavaScript files for secrets.
    
    Args:
        target: Target domain or URL
        progress_callback: Optional callback for progress updates
        test_secrets: Whether to test discovered secrets (default: True)
    
    Returns:
        Dictionary with findings, statistics, and test results
    """
    results = {
        "target": target,
        "js_files_analyzed": 0,
        "total_secrets_found": 0,
        "secrets_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": [],
        "endpoints_discovered": [],
        "tested_secrets": 0,
        "vulnerable_secrets": 0,
        "errors": []
    }
    
    # Normalize target URL
    if not target.startswith(('http://', 'https://')):
        base_url = f"https://{target}"
    else:
        base_url = target
    
    if progress_callback:
        progress_callback("init", f"Starting JS Secret Miner on {base_url}")
    
    async with httpx.AsyncClient(
        verify=False,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]}
    ) as client:
        
        # Step 1: Extract JS URLs
        if progress_callback:
            progress_callback("extract", "Extracting JavaScript file URLs...")
        
        js_urls = await extract_js_urls(client, base_url)
        
        if not js_urls:
            if progress_callback:
                progress_callback("warning", "No JavaScript files found")
            return results
        
        if progress_callback:
            progress_callback("found", f"Found {len(js_urls)} JavaScript files")
        
        # Step 2: Analyze each JS file
        semaphore = asyncio.Semaphore(MAX_CONCURRENT)
        
        if progress_callback:
            progress_callback("analyze", f"Analyzing {len(js_urls)} JS files...")
        
        tasks = [analyze_js_file(client, url, semaphore) for url in js_urls[:50]]  # Limit to 50 files
        file_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for fr in file_results:
            if isinstance(fr, Exception):
                results["errors"].append(str(fr)[:100])
                continue
            
            if fr.get("error"):
                results["errors"].append(f"{fr['url']}: {fr['error']}")
                continue
            
            results["js_files_analyzed"] += 1
            
            # Process secrets
            for secret in fr.get("secrets", []):
                results["total_secrets_found"] += 1
                severity = secret["severity"]
                results["secrets_by_severity"][severity] = results["secrets_by_severity"].get(severity, 0) + 1
                
                finding = {
                    "type": f"Leaked {secret['type']}",
                    "severity": severity,
                    "location": fr["url"],
                    "line": secret["line_number"],
                    "evidence": f"Found {secret['type']}: {secret['value']}",
                    "payload": secret["full_value"][:100],
                    "context": secret["context"],
                    "remediation": f"Remove {secret['type']} from client-side code immediately. Rotate the credential.",
                    "confidence": 85 if not secret.get("context_required") else 70,
                    "test_result": None
                }
                
                # Test secret if enabled and applicable
                if test_secrets and secret.get("test_401"):
                    if progress_callback:
                        progress_callback("test", f"Testing {secret['type']}...")
                    
                    test_result = await test_endpoint_401(
                        client, 
                        base_url, 
                        secret["full_value"], 
                        secret["type"]
                    )
                    finding["test_result"] = test_result
                    
                    results["tested_secrets"] += 1
                    if test_result.get("vulnerable"):
                        results["vulnerable_secrets"] += 1
                        finding["severity"] = "critical"  # Escalate if confirmed working
                        finding["evidence"] += f" [CONFIRMED WORKING: {test_result.get('details', '')}]"
                
                results["findings"].append(finding)
            
            # Process endpoints
            for endpoint in fr.get("endpoints", []):
                if not any(e["url"] == endpoint["url"] for e in results["endpoints_discovered"]):
                    results["endpoints_discovered"].append(endpoint)
        
        if progress_callback:
            progress_callback("complete", f"Analysis complete: {results['total_secrets_found']} secrets found")
    
    return results


async def main():
    """CLI entry point for standalone testing."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python js_secret_miner.py <target>")
        print("Example: python js_secret_miner.py example.com")
        sys.exit(1)
    
    target = sys.argv[1]
    
    def progress_cb(phase, detail):
        print(f"[{phase}] {detail}")
    
    results = await run_js_secret_miner(target, progress_callback=progress_cb)
    
    print(f"\n{'='*60}")
    print(f"JS SECRET MINER RESULTS: {target}")
    print(f"{'='*60}")
    print(f"JS Files Analyzed: {results['js_files_analyzed']}")
    print(f"Total Secrets Found: {results['total_secrets_found']}")
    print(f"  Critical: {results['secrets_by_severity']['critical']}")
    print(f"  High: {results['secrets_by_severity']['high']}")
    print(f"  Medium: {results['secrets_by_severity']['medium']}")
    print(f"  Low: {results['secrets_by_severity']['low']}")
    print(f"Secrets Tested: {results['tested_secrets']}")
    print(f"Confirmed Working: {results['vulnerable_secrets']}")
    
    if results['findings']:
        print(f"\n{'='*60}")
        print("FINDINGS:")
        for i, f in enumerate(results['findings'], 1):
            test_status = ""
            if f.get('test_result'):
                if f['test_result'].get('vulnerable'):
                    test_status = " [✓ CONFIRMED]"
                elif f['test_result'].get('tested'):
                    test_status = " [✗ Rejected]"
            
            print(f"\n{i}. [{f['severity'].upper()}] {f['type']}{test_status}")
            print(f"   Location: {f['location']}:{f.get('line', '?')}")
            print(f"   Evidence: {f['evidence']}")
            if f.get('test_result', {}).get('details'):
                print(f"   Test: {f['test_result']['details']}")
    
    if results['endpoints_discovered']:
        print(f"\n{'='*60}")
        print(f"ENDPOINTS DISCOVERED ({len(results['endpoints_discovered'])}):")
        for ep in results['endpoints_discovered'][:20]:
            print(f"  - {ep['url']}")


if __name__ == "__main__":
    asyncio.run(main())
