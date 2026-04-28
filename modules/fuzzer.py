"""
Bug Bounty Agent - Parameter Fuzzer
Brute forces parameters with smart wordlists to find hidden functionality.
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

# Common hidden parameter names
PARAM_WORDLIST = [
    "id", "uid", "user_id", "userid", "account",
    "page", "p", "pg", "offset", "limit", "count",
    "search", "q", "query", "keyword", "s", "term",
    "file", "filename", "path", "dir", "folder", "document",
    "url", "uri", "link", "href", "src", "source", "dest",
    "redirect", "redirect_url", "return", "return_url", "next", "goto", "callback",
    "cmd", "exec", "command", "run", "code",
    "template", "tpl", "view", "render", "layout", "theme",
    "debug", "test", "verbose", "dev", "admin", "internal",
    "token", "api_key", "apikey", "key", "secret", "auth",
    "format", "type", "output", "response_type", "content_type",
    "action", "act", "do", "method", "func", "function",
    "lang", "language", "locale", "l", "i18n",
    "email", "mail", "username", "login", "password", "pass",
    "name", "first_name", "last_name", "phone", "address",
    "role", "permission", "access_level", "is_admin", "admin",
    "price", "amount", "quantity", "discount", "coupon",
    "sort", "order", "orderby", "sort_by", "direction", "asc", "desc",
    "filter", "category", "cat", "tag", "status", "state",
    "include", "require", "import", "load",
    "config", "setting", "option", "preference",
    "width", "height", "size", "w", "h",
    "color", "bg", "background", "style", "css",
    "callback", "jsonp", "cb",
    "v", "version", "ver", "rev",
    "_", "timestamp", "t", "cache", "nocache",
]

# Interesting values to test with
FUZZ_VALUES = {
    "boolean": ["true", "false", "1", "0", "yes", "no"],
    "injection": ["'", '"', "<script>", "{{7*7}}", "${7*7}", "../../etc/passwd", "../", "%00"],
    "access": ["admin", "root", "1", "true", "yes"],
    "special": ["null", "undefined", "NaN", "[]", "{}", ""],
}


async def fuzz_params(domain: str, target_url: str = "") -> dict:
    """
    Discover hidden parameters by fuzzing.
    Tests common param names and looks for different responses.
    """
    base_url = target_url or f"https://{domain}"
    if not base_url.startswith("http"):
        base_url = f"https://{base_url}"

    # Try HTTPS, fallback HTTP
    try:
        async with httpx.AsyncClient(verify=False) as c:
            await c.get(base_url, timeout=5)
    except Exception:
        base_url = base_url.replace("https://", "http://")

    results = {
        "domain": domain,
        "base_url": base_url,
        "total_tested": 0,
        "hidden_params": [],
        "interesting_responses": [],
        "injection_hits": [],
    }

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # Get baseline response
    baseline_size = 0
    baseline_status = 0
    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        try:
            resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]})
            baseline_size = len(resp.content.decode('utf-8', errors='replace'))
            baseline_status = resp.status_code
        except Exception:
            return results

        # Phase 1: Discover which params change the response
        async def test_param(param: str):
            async with sem:
                try:
                    test_url = f"{base_url}{'&' if '?' in base_url else '?'}{param}=mia_fuzz_test"
                    resp = await client.get(test_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                    results["total_tested"] += 1

                    size = len(resp.content.decode('utf-8', errors='replace'))
                    status = resp.status_code

                    # Check if adding this param changes the response
                    size_diff = abs(size - baseline_size)
                    if size_diff > 50 or status != baseline_status:
                        entry = {
                            "param": param,
                            "url": test_url,
                            "status": status,
                            "size": size,
                            "size_diff": size_diff,
                            "baseline_status": baseline_status,
                            "reflected": "mia_fuzz_test" in resp.content.decode('utf-8', errors='replace'),
                        }
                        results["hidden_params"].append(entry)

                        if "mia_fuzz_test" in resp.content.decode('utf-8', errors='replace'):
                            entry["note"] = "REFLECTED -- potential XSS vector"

                except Exception:
                    pass

        # Run param discovery in batches
        for i in range(0, len(PARAM_WORDLIST), 20):
            batch = PARAM_WORDLIST[i:i + 20]
            await asyncio.gather(*[test_param(p) for p in batch])

        # Phase 2: Test discovered params with injection payloads
        for param_info in results["hidden_params"]:
            param = param_info["param"]
            for category, values in FUZZ_VALUES.items():
                for value in values:
                    async with sem:
                        try:
                            test_url = f"{base_url}{'&' if '?' in base_url else '?'}{param}={urllib.parse.quote(value)}"
                            resp = await client.get(
                                test_url,
                                headers={"User-Agent": USER_AGENTS[0]},
                                follow_redirects=True,
                            )
                            results["total_tested"] += 1

                            # Check for injection indicators
                            body = resp.content.decode('utf-8', errors='replace')

                            if category == "injection":
                                # XSS reflection
                                if value in body and value in ("<script>", "{{7*7}}", "${7*7}"):
                                    if value == "{{7*7}}" and "49" in body:
                                        results["injection_hits"].append({
                                            "param": param,
                                            "payload": value,
                                            "type": "Template Injection",
                                            "severity": "critical",
                                            "evidence": "{{7*7}} evaluated to 49",
                                        })
                                    elif value == "${7*7}" and "49" in body:
                                        results["injection_hits"].append({
                                            "param": param,
                                            "payload": value,
                                            "type": "Expression Injection",
                                            "severity": "critical",
                                            "evidence": "${7*7} evaluated to 49",
                                        })
                                    elif value == "<script>" and "<script>" in body:
                                        results["injection_hits"].append({
                                            "param": param,
                                            "payload": value,
                                            "type": "Unescaped HTML",
                                            "severity": "high",
                                            "evidence": "HTML tag reflected without encoding",
                                        })

                                # SQL errors
                                if value == "'":
                                    sql_errors = ["sql", "mysql", "syntax error", "ORA-", "PostgreSQL", "sqlite"]
                                    for err in sql_errors:
                                        if err.lower() in body.lower():
                                            results["injection_hits"].append({
                                                "param": param,
                                                "payload": value,
                                                "type": "SQL Error",
                                                "severity": "critical",
                                                "evidence": f"SQL error triggered with single quote: {err}",
                                            })
                                            break

                                # Path traversal
                                if "../../etc/passwd" in value and ("root:" in body or "/bin/" in body):
                                    results["injection_hits"].append({
                                        "param": param,
                                        "payload": value,
                                        "type": "Path Traversal",
                                        "severity": "critical",
                                        "evidence": "/etc/passwd content in response",
                                    })

                            elif category == "access":
                                # Check if access params change behavior
                                if abs(len(body) - baseline_size) > 200:
                                    results["interesting_responses"].append({
                                        "param": param,
                                        "value": value,
                                        "size_diff": abs(len(body) - baseline_size),
                                        "note": f"'{param}={value}' significantly changes response ({abs(len(body) - baseline_size)} bytes diff)",
                                    })

                        except Exception:
                            pass

    return results
