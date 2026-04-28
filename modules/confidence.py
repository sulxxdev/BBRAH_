"""
Confidence Scoring Module -- Phase 4a of Agent Brain Upgrade.

Every finding gets a confidence score (0-100) based on how
certain we are it's a real vulnerability, not a false positive.

Scoring rules:
  +30  Baseline comparison passed (evidence only in test, not baseline)
  +20  Payload reflected/active in response
  +15  Status code changed with payload
  +10  Response size changed significantly (>20% diff)
  +10  Tech stack matches attack type
  +15  Verified executable (XSS context check passed)
  -50  Known false positive pattern (Sentry, GTM, alphabet)
  -20  WAF blocked response
  +30  SSTI dual math verified
  +10  Multiple evidence patterns found
"""


# Known false positive indicators -- if evidence matches these, penalize hard
FALSE_POSITIVE_INDICATORS = [
    # Sentry release IDs look like API keys
    "sentry", "dsn", "release",
    # GTM container IDs
    "gtm-", "gtm_", "google tag manager",
    # Google Analytics
    "ua-", "g-",
    # Alphabet / charset strings
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    # Test/example values
    "example", "placeholder", "test123", "dummy",
]

# Vuln types that benefit from specific tech stacks
TECH_VULN_AFFINITY = {
    "SQL Injection": ["php", "mysql", "postgresql", "mariadb", "mssql", "wordpress", "drupal", "laravel"],
    "SSTI": ["python", "flask", "jinja2", "django", "tornado", "twig", "php", "ruby", "rails"],
    "XSS": [],  # XSS is tech-agnostic
    "NoSQL Injection": ["node.js", "mongodb", "express", "meteor"],
    "Log4Shell": ["java", "spring", "tomcat", "wildfly", "jboss"],
    "PHP Deserialization": ["php", "laravel", "symfony", "wordpress", "drupal"],
    "Java Deserialization": ["java", "spring", "tomcat", "wildfly", "jboss"],
    "Prototype Pollution": ["node.js", "express", "react", "angular", "vue"],
    "Path Traversal": ["php", "java", "python", "node.js"],
    "SSRF": [],  # SSRF is tech-agnostic
    "CORS Misconfiguration": [],  # tech-agnostic
    "Open Redirect": [],
    "XXE": ["java", "php", ".net"],
}


def calculate_confidence(finding: dict) -> int:
    """
    Calculate confidence score (0-100) for a finding.

    Args:
        finding: dict with keys like type, severity, evidence, payload,
                 confidence (may have existing baseline confidence),
                 xss_executable, baseline_verified, waf_blocked,
                 ssti_dual_verified, tech_stack, etc.

    Returns:
        int: confidence score 0-100
    """
    score = 0
    reasons = []

    vuln_type = finding.get("type", "")
    evidence = str(finding.get("evidence", "")).lower()
    payload = str(finding.get("payload", ""))
    severity = finding.get("severity", "").lower()

    # ── POSITIVE SIGNALS ──

    # 1. Baseline comparison passed (+30)
    existing_confidence = finding.get("confidence", 0)
    baseline_verified = finding.get("baseline_verified", False)
    if baseline_verified or existing_confidence >= 80:
        score += 30
        reasons.append("+30: baseline verified")
    elif existing_confidence >= 60:
        score += 20
        reasons.append("+20: baseline partially verified")

    # 2. Payload reflected/active in response (+20)
    payload_reflected = finding.get("payload_reflected", False)
    if payload_reflected:
        score += 20
        reasons.append("+20: payload reflected")
    elif payload and len(payload) > 3:
        # Check if evidence mentions reflection
        if any(kw in evidence for kw in ["reflected", "injected", "present in response", "payload"]):
            score += 20
            reasons.append("+20: payload evidence in response")

    # 3. Status code changed with payload (+15)
    status_changed = finding.get("status_changed", False)
    baseline_status = finding.get("baseline_status", 0)
    test_status = finding.get("test_status", 0)
    if status_changed or (baseline_status > 0 and test_status > 0 and baseline_status != test_status):
        score += 15
        reasons.append("+15: status code changed")

    # 4. Response size changed significantly >20% (+10)
    response_diff = finding.get("response_diff_bytes", 0)
    baseline_size = finding.get("baseline_size", 0)
    if baseline_size > 0 and response_diff > 0:
        diff_pct = (response_diff / max(baseline_size, 1)) * 100
        if diff_pct > 20:
            score += 10
            reasons.append(f"+10: response size diff {diff_pct:.0f}%")
    elif response_diff > 500:
        # No baseline size but big diff
        score += 10
        reasons.append("+10: large response diff")

    # 5. Tech stack matches attack type (+10)
    tech_stack = finding.get("tech_stack", [])
    if isinstance(tech_stack, str):
        tech_stack = [tech_stack]
    if tech_stack and vuln_type:
        # Find the best matching vuln type key
        # Sort by key length descending so "NoSQL Injection" matches before "SQL Injection"
        matched_affinity = None
        vuln_lower = vuln_type.lower()
        sorted_types = sorted(TECH_VULN_AFFINITY.keys(), key=len, reverse=True)
        for vtype in sorted_types:
            if vtype.lower() in vuln_lower:
                matched_affinity = TECH_VULN_AFFINITY[vtype]
                break
        if matched_affinity is not None:
            # Empty list means tech-agnostic -- always matches
            if not matched_affinity:
                score += 10
                reasons.append("+10: tech-agnostic vuln")
            else:
                tech_lower = [t.lower() for t in tech_stack]
                if any(t in tech_lower for t in matched_affinity):
                    score += 10
                    reasons.append("+10: tech stack matches")

    # 6. XSS verified executable (+15)
    xss_executable = finding.get("xss_executable", None)
    if xss_executable is True:
        score += 15
        reasons.append("+15: XSS verified executable")

    # 7. SSTI dual math verified (+30)
    ssti_dual = finding.get("ssti_dual_verified", False)
    if ssti_dual:
        score += 30
        reasons.append("+30: SSTI dual math verified")

    # 8. Multiple evidence patterns (+10)
    evidence_count = finding.get("evidence_count", 0)
    if evidence_count >= 2:
        score += 10
        reasons.append(f"+10: {evidence_count} evidence patterns")
    elif "|" in evidence and evidence.count("|") >= 2:
        score += 10
        reasons.append("+10: multiple evidence indicators")

    # ── NEGATIVE SIGNALS ──

    # 9. Known false positive pattern (-50)
    is_fp = False
    for fp_indicator in FALSE_POSITIVE_INDICATORS:
        if fp_indicator in evidence:
            is_fp = True
            break
    if is_fp:
        score -= 50
        reasons.append("-50: known false positive pattern")

    # Check finding's own fp flag
    if finding.get("known_false_positive", False):
        score -= 50
        reasons.append("-50: flagged as known FP")

    # 10. WAF blocked response (-20)
    waf_blocked = finding.get("waf_blocked", False)
    if waf_blocked:
        score -= 20
        reasons.append("-20: WAF blocked")

    # ── BONUS: severity-based minimum ──
    # If the finding already came with high confidence from the module, respect it
    if existing_confidence > 0 and existing_confidence > score:
        # Blend: weight existing confidence at 40%, calculated at 60%
        blended = int(existing_confidence * 0.4 + score * 0.6)
        if blended > score:
            score = blended
            reasons.append(f"blended with module confidence ({existing_confidence})")

    # Clamp to 0-100
    score = max(0, min(100, score))

    # Store reasons for debugging
    finding["confidence_reasons"] = reasons

    return score


def apply_confidence_threshold(findings: list, threshold: int = 40) -> list:
    """
    Apply confidence threshold to findings.
    Findings below threshold get severity downgraded to 'info'.

    Args:
        findings: list of finding dicts
        threshold: minimum confidence to keep original severity (default 40)

    Returns:
        list of findings with confidence scores and possible severity downgrades
    """
    for finding in findings:
        confidence = calculate_confidence(finding)
        finding["confidence"] = confidence

        if confidence < threshold:
            original_severity = finding.get("severity", "info")
            if original_severity != "info":
                finding["original_severity"] = original_severity
                finding["severity"] = "info"
                finding["severity_downgraded"] = True
                finding["downgrade_reason"] = f"Confidence {confidence}% below threshold {threshold}%"

    return findings
