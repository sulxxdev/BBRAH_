"""
Bug Bounty Agent - Finding Deduplication & Smart Reporting
Removes duplicate findings and ranks by exploitability.
"""

import logging
from typing import Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Severity weight for sorting
SEVERITY_WEIGHT = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

# Which finding types are more exploitable (higher = more valuable for bounties)
EXPLOITABILITY = {
    "SQL Injection (Error-based)": 10,
    "SQL Injection (Boolean-based)": 10,
    "Server-Side Template Injection": 10,
    "Expression Language Injection": 10,
    "Server-Side Request Forgery (SSRF)": 9,
    "Exposed Environment File": 9,
    "Database Backup Exposed": 9,
    "HTTP Response Splitting": 9,
    "Access Control Bypass via Header": 9,
    "Reflected XSS": 8,
    "Broken Access Control": 8,
    "Potential IDOR (Authenticated)": 8,
    "CRLF Injection": 7,
    "CRLF Injection (Cookie)": 7,
    "Exposed Git Repository": 7,
    "CORS Misconfiguration": 7,
    "Potential IDOR": 7,
    "Sensitive Data Exposure": 6,
    "Host Header Injection": 6,
    "Missing Authentication": 6,
    "Debug Endpoint Exposed": 6,
    "Spring Actuator Exposed": 6,
    "Open Redirect": 5,
    "Missing Rate Limiting": 4,
    "PHP Info Exposed": 3,
    "WordPress User Enumeration": 3,
    "Debug/Error Information Disclosure": 3,
    "Host Header Redirect": 3,
    "API Documentation Exposed": 2,
    "Technology Stack Disclosed": 1,
}


def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """
    Remove duplicate findings based on type + endpoint base path.
    Keeps the most severe/detailed version of each unique finding.
    """
    seen = {}

    for finding in findings:
        # Create a dedup key: type + base path (ignore query params)
        vuln_type = finding.get("type", "")
        location = finding.get("location", "")

        # Normalize location: strip query params for comparison
        parsed = urlparse(location)
        base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        dedup_key = f"{vuln_type}|{base_path}"

        if dedup_key in seen:
            # Keep the one with more evidence or higher severity
            existing = seen[dedup_key]
            existing_weight = SEVERITY_WEIGHT.get(existing.get("severity", ""), 0)
            new_weight = SEVERITY_WEIGHT.get(finding.get("severity", ""), 0)

            if new_weight > existing_weight:
                seen[dedup_key] = finding
            elif new_weight == existing_weight and len(finding.get("evidence", "")) > len(existing.get("evidence", "")):
                seen[dedup_key] = finding
        else:
            seen[dedup_key] = finding

    return list(seen.values())


def rank_findings(findings: list[dict]) -> list[dict]:
    """
    Rank findings by bounty potential:
    1. Severity (critical > high > medium > low)
    2. Exploitability score
    3. Chained findings get a boost
    """
    def sort_key(f):
        sev = SEVERITY_WEIGHT.get(f.get("severity", ""), 0)
        exploit = EXPLOITABILITY.get(f.get("type", ""), 5)
        chained = 2 if "CHAIN" in f.get("evidence", "") else 0
        return (sev + chained, exploit)

    return sorted(findings, key=sort_key, reverse=True)


def estimate_bounty(finding: dict) -> dict:
    """Estimate potential bounty payout for a finding."""
    vuln_type = finding.get("type", "")
    severity = finding.get("severity", "medium")
    chained = "CHAIN" in finding.get("evidence", "")

    # Base bounty ranges by severity
    ranges = {
        "critical": (1000, 10000),
        "high": (500, 5000),
        "medium": (100, 1000),
        "low": (50, 300),
        "info": (0, 50),
    }

    min_b, max_b = ranges.get(severity, (50, 500))

    # Adjust by exploitability
    exploit_score = EXPLOITABILITY.get(vuln_type, 5)
    multiplier = exploit_score / 10

    min_est = int(min_b * multiplier)
    max_est = int(max_b * multiplier)

    if chained:
        min_est = int(min_est * 1.5)
        max_est = int(max_est * 1.5)

    return {
        "min": min_est,
        "max": max_est,
        "range_str": f"${min_est} - ${max_est}",
        "confidence": "high" if exploit_score >= 8 else "medium" if exploit_score >= 5 else "low",
    }


def generate_summary(findings: list[dict], domain: str) -> dict:
    """Generate a smart summary of all findings."""
    deduped = deduplicate_findings(findings)
    ranked = rank_findings(deduped)

    total_min = 0
    total_max = 0
    finding_summaries = []

    for f in ranked:
        bounty = estimate_bounty(f)
        total_min += bounty["min"]
        total_max += bounty["max"]

        finding_summaries.append({
            **f,
            "bounty_estimate": bounty,
            "exploitability": EXPLOITABILITY.get(f.get("type", ""), 5),
        })

    severity_counts = {}
    for f in deduped:
        s = f.get("severity", "unknown")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    return {
        "domain": domain,
        "original_count": len(findings),
        "deduped_count": len(deduped),
        "duplicates_removed": len(findings) - len(deduped),
        "severity_counts": severity_counts,
        "findings": finding_summaries,
        "total_bounty_estimate": {
            "min": total_min,
            "max": total_max,
            "range_str": f"${total_min} - ${total_max}",
        },
        "top_finding": finding_summaries[0] if finding_summaries else None,
    }
