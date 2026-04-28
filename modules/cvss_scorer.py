"""
Bug Bounty Agent - CVSS 3.1 Scorer
Calculate real CVSS scores with vector strings.
Turn "XSS found" into "CVSS 8.1 (High) AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"
"""

import math
import logging

logger = logging.getLogger(__name__)

# CVSS 3.1 Metric Values
METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},  # Attack Vector
    "AC": {"L": 0.77, "H": 0.44},                           # Attack Complexity
    "PR": {                                                    # Privileges Required
        "N": {"U": 0.85, "C": 0.85},
        "L": {"U": 0.62, "C": 0.68},
        "H": {"U": 0.27, "C": 0.50},
    },
    "UI": {"N": 0.85, "R": 0.62},                            # User Interaction
    "S": {"U": "unchanged", "C": "changed"},                  # Scope
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},                  # Confidentiality
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},                  # Integrity
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},                  # Availability
}

# Vuln type to CVSS vector mapping
VULN_CVSS_MAP = {
    "Reflected XSS": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "Reflected XSS (POST)": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "Context-Aware XSS": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "Context-Aware XSS POST": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "Stored XSS": {"AV": "N", "AC": "L", "PR": "L", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "DOM XSS": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "SQL Injection": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "SQL Injection (Error-based)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "SQL Injection (Boolean-based)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"},
    "SQL Injection (Boolean-based POST)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"},
    "SQL Injection (Time-based Blind)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "SQL Injection (API Error Leak)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "NoSQL Injection Auth Bypass": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "Server-Side Template Injection": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "Local File Inclusion": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "Local File Inclusion (PHP filter)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "Remote File Inclusion": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "SSRF": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "L", "A": "N"},
    "SSRF to AWS Cloud Metadata": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "SSRF to GCP Cloud Metadata": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "SSRF to DIGITALOCEAN Cloud Metadata": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "XXE": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "L", "A": "L"},
    "Cross-Site Request Forgery (CSRF)": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "N", "I": "L", "A": "N"},
    "IDOR": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "IDOR (API Object Access)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "JWT Weak Secret (Cracked)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "JWT Algorithm None Bypass": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "JWT Missing Expiration": {"AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "L", "A": "N"},
    "Sensitive Data in JWT": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "File Upload Bypass": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
    "GraphQL Introspection Enabled": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
    "GraphQL IDOR": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "GraphQL Batch Query (DoS Risk)": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "L"},
    "Exposed Git Repository": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "Database Backup Exposed": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "Debug Mode Enabled via Parameter": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
    "Debug Endpoint Exposed": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
    "Hardcoded API Key in JavaScript": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"},
    "Missing Rate Limiting": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "L", "A": "N"},
    "Server-Side Prototype Pollution": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"},
    "Client-Side Prototype Pollution Vector": {"AV": "N", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"},
    "Race Condition": {"AV": "N", "AC": "H", "PR": "L", "UI": "N", "S": "U", "C": "N", "I": "H", "A": "N"},
    "OAuth Open Redirect": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    "Password Reset Poisoning (Host Header)": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"},
    "2FA Brute Force (No Rate Limiting)": {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"},
    "Spring Actuator Exposed": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
    "No WAF Detected": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "N"},
}

# Business impact templates
BUSINESS_IMPACT = {
    "SQL Injection": "An attacker can extract the entire database including customer credentials, PII (names, addresses, emails, phone numbers), financial records, and internal business data. This can lead to mass data breaches, regulatory fines (GDPR/CCPA), and complete loss of customer trust.",
    "Reflected XSS": "An attacker can craft malicious links that, when clicked by authenticated users, steal their session cookies, redirect them to phishing pages, or perform actions on their behalf (transfer funds, change passwords, exfiltrate data).",
    "SSRF": "An attacker can force the server to make requests to internal services, potentially accessing cloud provider metadata (AWS keys, GCP tokens), internal APIs, databases, and admin panels that are not exposed to the internet.",
    "SSRF to AWS Cloud Metadata": "CRITICAL: An attacker can steal AWS IAM credentials from the instance metadata service, gaining full access to the cloud environment. This can lead to data theft, infrastructure takeover, and lateral movement across the entire cloud account.",
    "SSRF to DIGITALOCEAN Cloud Metadata": "CRITICAL: An attacker can access DigitalOcean droplet metadata, potentially obtaining API tokens and infrastructure details that enable full cloud account compromise.",
    "File Upload Bypass": "An attacker can upload malicious files (web shells, malware) that execute on the server, leading to Remote Code Execution (RCE). This gives the attacker full control of the server, access to all data, and the ability to pivot to internal networks.",
    "NoSQL Injection Auth Bypass": "An attacker can bypass authentication entirely using MongoDB operator injection, gaining access to any user account including admin. No credentials needed.",
    "JWT Weak Secret (Cracked)": "An attacker who cracks the JWT signing secret can forge tokens for any user, including administrators. This bypasses all authentication and authorization controls.",
    "Server-Side Template Injection": "CRITICAL: An attacker can execute arbitrary code on the server through template injection. This is equivalent to Remote Code Execution -- full server compromise, data theft, lateral movement.",
    "IDOR": "An attacker can access other users' data by manipulating object references (IDs). This can expose personal information, financial records, and private communications of all users in the system.",
    "Cross-Site Request Forgery (CSRF)": "An attacker can trick authenticated users into performing unintended actions (changing passwords, transferring funds, modifying settings) by luring them to a malicious page.",
    "Exposed Git Repository": "An attacker can download the entire source code including commit history, which often contains hardcoded credentials, API keys, database connection strings, and internal documentation. This is a goldmine for further attacks.",
    "Database Backup Exposed": "An attacker can download database backup files containing all user data, credentials, financial records, and business information. This is a complete data breach without needing any exploitation.",
    "Race Condition": "An attacker can exploit timing vulnerabilities to perform actions multiple times (double-spend money, redeem coupons repeatedly, inflate votes/likes) by sending concurrent requests.",
    "XXE": "An attacker can read arbitrary files from the server, perform SSRF to internal services, and potentially achieve Remote Code Execution through XML External Entity injection.",
    "Hardcoded API Key in JavaScript": "An attacker can extract API keys from client-side JavaScript and use them to access backend services, potentially with elevated privileges.",
    "OAuth Open Redirect": "An attacker can steal OAuth authorization codes or tokens by redirecting the OAuth flow to a malicious domain. This enables account takeover.",
    "GraphQL Introspection Enabled": "An attacker can dump the entire API schema, revealing all queries, mutations, types, and fields. This is a roadmap for discovering hidden endpoints and sensitive operations.",
    "Missing Rate Limiting": "An attacker can perform brute force attacks against login endpoints, password reset functions, or OTP verification without being blocked.",
}

# Bounty estimation ranges (USD)
BOUNTY_RANGES = {
    "critical": {"low": 1000, "mid": 3000, "high": 10000, "top": 25000},
    "high": {"low": 500, "mid": 1500, "high": 5000, "top": 10000},
    "medium": {"low": 150, "mid": 500, "high": 1500, "top": 3000},
    "low": {"low": 50, "mid": 150, "high": 500, "top": 1000},
    "info": {"low": 0, "mid": 0, "high": 100, "top": 250},
}


def calculate_cvss(vector: dict) -> tuple:
    """Calculate CVSS 3.1 base score from vector components."""
    av = METRICS["AV"][vector["AV"]]
    ac = METRICS["AC"][vector["AC"]]
    scope = vector["S"]
    pr = METRICS["PR"][vector["PR"]][scope[0]]  # U or C
    ui = METRICS["UI"][vector["UI"]]
    c = METRICS["C"][vector["C"]]
    i = METRICS["I"][vector["I"]]
    a = METRICS["A"][vector["A"]]

    # Impact Sub Score
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    # Exploitability
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0, "None"

    if scope == "U":
        score = min(impact + exploitability, 10.0)
    else:
        score = min(1.08 * (impact + exploitability), 10.0)

    # Round up to 1 decimal
    score = math.ceil(score * 10) / 10

    # Severity rating
    if score == 0:
        rating = "None"
    elif score <= 3.9:
        rating = "Low"
    elif score <= 6.9:
        rating = "Medium"
    elif score <= 8.9:
        rating = "High"
    else:
        rating = "Critical"

    return score, rating


def get_vector_string(vector: dict) -> str:
    """Build CVSS 3.1 vector string."""
    return f"CVSS:3.1/AV:{vector['AV']}/AC:{vector['AC']}/PR:{vector['PR']}/UI:{vector['UI']}/S:{vector['S']}/C:{vector['C']}/I:{vector['I']}/A:{vector['A']}"


def score_finding(finding: dict) -> dict:
    """Score a single finding with CVSS, business impact, and bounty estimate."""
    vuln_type = finding.get("type", "")
    severity = finding.get("severity", "medium").lower()

    # Find matching CVSS vector
    vector = None
    for key, vec in VULN_CVSS_MAP.items():
        if key.lower() in vuln_type.lower() or vuln_type.lower() in key.lower():
            vector = vec
            break

    # Partial match fallback
    if not vector:
        for key, vec in VULN_CVSS_MAP.items():
            type_words = set(vuln_type.lower().split())
            key_words = set(key.lower().split())
            if len(type_words & key_words) >= 2:
                vector = vec
                break

    # Default vector based on severity
    if not vector:
        defaults = {
            "critical": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
            "high": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"},
            "medium": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"},
            "low": {"AV": "N", "AC": "H", "PR": "L", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"},
            "info": {"AV": "N", "AC": "H", "PR": "H", "UI": "R", "S": "U", "C": "N", "I": "N", "A": "N"},
        }
        vector = defaults.get(severity, defaults["medium"])

    score, rating = calculate_cvss(vector)
    vector_string = get_vector_string(vector)

    # Business impact
    impact = ""
    for key, text in BUSINESS_IMPACT.items():
        if key.lower() in vuln_type.lower() or vuln_type.lower() in key.lower():
            impact = text
            break

    if not impact:
        impact = f"This {severity}-severity vulnerability ({vuln_type}) could be exploited by an attacker to compromise the application's security posture."

    # Bounty estimate
    bounty = BOUNTY_RANGES.get(severity, BOUNTY_RANGES["medium"])

    return {
        "cvss_score": score,
        "cvss_rating": rating,
        "cvss_vector": vector_string,
        "business_impact": impact,
        "bounty_estimate": bounty,
    }


def score_all_findings(findings: list) -> list:
    """Score all findings and return enriched list."""
    scored = []
    for f in findings:
        enrichment = score_finding(f)
        enriched = {**f, **enrichment}
        scored.append(enriched)
    return scored
