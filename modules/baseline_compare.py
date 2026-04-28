"""
Baseline Response Comparison Module
Phase 2a of Agent Brain Upgrade.
Phase 3b: WAF Block Detection added.

Core idea: don't just detect evidence -- verify it exists ONLY when
the attack payload is injected, not in the normal baseline response.

This kills false positives where sites naturally contain SQL error
keywords, "49" strings, or user input reflections.
"""

import re
import urllib.parse


# ═══════════════════════════════════════════════
# PHASE 3b: WAF Block Detection
# ═══════════════════════════════════════════════

# WAF signature patterns -- (regex_or_literal, waf_name)
WAF_SIGNATURES = [
    # Cloudflare
    (r"cloudflare", "Cloudflare"),
    (r"cf-ray", "Cloudflare"),
    (r"__cf_bm", "Cloudflare"),
    (r"cloudflare-nginx", "Cloudflare"),
    (r"attention required.*cloudflare", "Cloudflare"),
    (r"ray id:", "Cloudflare"),

    # AWS WAF
    (r"awselb", "AWS WAF"),
    (r"x-amzn-requestid", "AWS WAF"),
    (r"aws.*waf", "AWS WAF"),
    (r"request blocked.*aws", "AWS WAF"),

    # ModSecurity
    (r"mod_security", "ModSecurity"),
    (r"modsecurity", "ModSecurity"),
    (r"noyb", "ModSecurity"),

    # Akamai
    (r"akamai", "Akamai"),
    (r"akamaighost", "Akamai"),
    (r"x-akamai", "Akamai"),

    # Imperva / Incapsula
    (r"incapsula", "Imperva"),
    (r"imperva", "Imperva"),
    (r"x-cdn: incapsula", "Imperva"),
    (r"visid_incap_", "Imperva"),

    # Sucuri
    (r"sucuri", "Sucuri"),
    (r"x-sucuri", "Sucuri"),

    # F5 BigIP
    (r"bigip", "F5 BigIP"),
    (r"f5-trafficshield", "F5"),

    # Barracuda
    (r"barracuda", "Barracuda"),
    (r"barra_counter_session", "Barracuda"),

    # Fortinet / FortiWeb
    (r"fortigate", "Fortinet"),
    (r"fortiweb", "Fortinet"),

    # Generic block patterns
    (r"web application firewall", "Unknown WAF"),
    (r"request blocked", "Unknown WAF"),
    (r"access denied", "Unknown WAF"),
    (r"403 forbidden.*security", "Unknown WAF"),
    (r"your request has been blocked", "Unknown WAF"),
    (r"this request was blocked by the security rules", "Unknown WAF"),
]


def is_waf_block(status: int, headers: dict, body: str) -> dict:
    """
    Detect if a response is a WAF block rather than a real application response.

    Args:
        status: HTTP status code
        headers: Response headers (dict or httpx Headers)
        body: Response body text

    Returns:
        dict with:
            blocked: bool -- True if this looks like a WAF block
            waf_name: str -- Identified WAF name (empty if not blocked)
            evidence: str -- What triggered the detection
    """
    result = {"blocked": False, "waf_name": "", "evidence": ""}

    # Normalize headers to a single lowercase string for searching
    header_str = ""
    if hasattr(headers, "items"):
        for k, v in headers.items():
            header_str += f"{k}: {v}\n".lower()
    elif isinstance(headers, dict):
        for k, v in headers.items():
            header_str += f"{k}: {v}\n".lower()

    body_lower = body.lower() if body else ""
    combined = header_str + " " + body_lower

    # Status codes that strongly indicate WAF blocks
    waf_statuses = {403, 406, 429, 503}

    if status not in waf_statuses:
        # Non-block status -- only check for WAF signatures if very suspicious
        # Some WAFs return 200 with block pages
        for pattern, waf_name in WAF_SIGNATURES:
            try:
                if re.search(pattern, body_lower, re.IGNORECASE):
                    # Even with 200, if body looks like a block page...
                    if any(kw in body_lower for kw in ["blocked", "denied", "captcha", "security check"]):
                        result["blocked"] = True
                        result["waf_name"] = waf_name
                        result["evidence"] = f"Status {status} with WAF signature: {pattern}"
                        return result
            except re.error:
                pass
        return result

    # Status is suspicious -- check for WAF signatures
    for pattern, waf_name in WAF_SIGNATURES:
        try:
            if re.search(pattern, combined, re.IGNORECASE):
                result["blocked"] = True
                result["waf_name"] = waf_name
                result["evidence"] = f"Status {status} with {waf_name} signature: {pattern}"
                return result
        except re.error:
            pass

    # Generic block detection for 403/406/429/503 without specific WAF signature
    if status == 429:
        result["blocked"] = True
        result["waf_name"] = "Rate Limiter"
        result["evidence"] = f"Status 429 Too Many Requests"
        # Check for Retry-After
        retry_after = ""
        for k, v in (headers.items() if hasattr(headers, "items") else headers.items()):
            if k.lower() == "retry-after":
                retry_after = str(v)
                break
        if retry_after:
            result["evidence"] += f" (Retry-After: {retry_after})"
        return result

    if status == 403:
        # 403 could be legitimate access denied -- check for WAF-specific content
        block_indicators = ["blocked", "denied", "firewall", "security", "captcha",
                           "forbidden", "not allowed", "waf", "protection"]
        for indicator in block_indicators:
            if indicator in body_lower:
                result["blocked"] = True
                result["waf_name"] = "Unknown WAF"
                result["evidence"] = f"Status 403 with block indicator: '{indicator}'"
                return result

    if status == 406:
        result["blocked"] = True
        result["waf_name"] = "Unknown WAF"
        result["evidence"] = "Status 406 Not Acceptable (common WAF response)"
        return result

    return result


async def verify_with_baseline(client, url, param, payload, evidence_patterns, timeout=8):
    """
    Compare a baseline (benign) request vs an attack request.

    Args:
        client: httpx.AsyncClient instance
        url: Base URL to test (without query params for the target param)
        param: Parameter name to inject into
        payload: Attack payload string
        evidence_patterns: List of regex patterns or literal strings to look for.
                          Strings starting with 're:' are treated as regex.
        timeout: Request timeout in seconds

    Returns:
        dict with:
            verified: bool -- True if evidence found ONLY in attack response
            confidence: int 0-100
            baseline_has_evidence: bool
            test_has_evidence: bool
            response_diff_bytes: int -- absolute size difference
            baseline_status: int
            test_status: int
    """
    result = {
        "verified": False,
        "confidence": 0,
        "baseline_has_evidence": False,
        "test_has_evidence": False,
        "response_diff_bytes": 0,
        "baseline_status": 0,
        "test_status": 0,
    }

    benign_value = "test123xyzbenign"

    # Build URLs -- handle existing query strings
    parsed = urllib.parse.urlparse(url)
    existing_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    def build_url(value):
        params_copy = dict(existing_params)
        params_copy[param] = [value]
        new_query = urllib.parse.urlencode(params_copy, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    baseline_url = build_url(benign_value)
    attack_url = build_url(payload)

    # Step 1: Fetch baseline
    try:
        baseline_resp = await client.get(baseline_url, timeout=timeout)
        baseline_body = baseline_resp.content.decode("utf-8", errors="replace")
        result["baseline_status"] = baseline_resp.status_code
    except Exception:
        # Can't get baseline -- can't verify, return low confidence
        result["confidence"] = 20
        return result

    # Step 2: Fetch attack
    try:
        attack_resp = await client.get(attack_url, timeout=timeout)
        attack_body = attack_resp.content.decode("utf-8", errors="replace")
        result["test_status"] = attack_resp.status_code
    except Exception:
        result["confidence"] = 10
        return result

    # Step 3: Compare evidence
    result["response_diff_bytes"] = abs(len(attack_body) - len(baseline_body))

    baseline_matches = 0
    attack_matches = 0

    for pattern in evidence_patterns:
        if isinstance(pattern, str) and pattern.startswith("re:"):
            # Regex pattern
            regex = pattern[3:]
            if re.search(regex, baseline_body, re.IGNORECASE):
                baseline_matches += 1
            if re.search(regex, attack_body, re.IGNORECASE):
                attack_matches += 1
        else:
            # Literal string match
            if pattern.lower() in baseline_body.lower():
                baseline_matches += 1
            if pattern.lower() in attack_body.lower():
                attack_matches += 1

    result["baseline_has_evidence"] = baseline_matches > 0
    result["test_has_evidence"] = attack_matches > 0

    # Verification logic
    if attack_matches > 0 and baseline_matches == 0:
        # Evidence in attack only -- VERIFIED
        result["verified"] = True
        result["confidence"] = 85

        # Boost confidence if status codes differ meaningfully
        if result["test_status"] != result["baseline_status"]:
            result["confidence"] = min(95, result["confidence"] + 10)

        # Boost if response size differs significantly
        if result["response_diff_bytes"] > 200:
            result["confidence"] = min(95, result["confidence"] + 5)

    elif attack_matches > 0 and baseline_matches > 0:
        # Evidence in BOTH -- likely false positive
        result["verified"] = False
        result["confidence"] = 15

    elif attack_matches == 0:
        # No evidence in attack response at all
        result["verified"] = False
        result["confidence"] = 0

    return result


async def verify_sqli_baseline(client, url, param, payload, matched_pattern, timeout=8):
    """
    Convenience wrapper for SQLi verification.
    Takes the specific SQL error pattern that matched and verifies it.
    """
    evidence = [f"re:{matched_pattern}"]
    return await verify_with_baseline(client, url, param, payload, evidence, timeout)


async def verify_xss_baseline(client, url, param, payload, timeout=8):
    """
    Convenience wrapper for XSS verification.
    Checks if the exact payload string appears only in the attack response.
    """
    evidence = [payload]
    return await verify_with_baseline(client, url, param, payload, evidence, timeout)
