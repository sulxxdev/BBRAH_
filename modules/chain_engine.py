"""
Bug Bounty Agent - Vulnerability Chaining Engine v2
Finds high-impact attack chains by combining individual findings.
This is how you turn $500 bugs into $10,000 bugs.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Chain database: if finding A + finding B exist, create chain C
CHAIN_RULES = [
    {
        "id": "xss_no_csp",
        "name": "XSS + No CSP = Full Cookie Theft",
        "requires": [
            {"type_contains": "XSS"},
            {"missing_header": "content-security-policy"},
        ],
        "impact": "critical",
        "description": "Reflected/Stored XSS with no Content-Security-Policy header. Attacker can execute arbitrary JavaScript including document.cookie theft, keylogging, and full session hijacking.",
        "bounty_multiplier": 2.0,
        "attack_scenario": "1. Attacker crafts URL with XSS payload\n2. Victim clicks link\n3. JavaScript executes, steals session cookie\n4. Attacker uses cookie to impersonate victim",
    },
    {
        "id": "xss_cookie_no_httponly",
        "name": "XSS + Cookies Without HttpOnly = Session Hijacking",
        "requires": [
            {"type_contains": "XSS"},
            {"cookie_missing_flag": "HttpOnly"},
        ],
        "impact": "critical",
        "description": "XSS combined with cookies that lack HttpOnly flag. Session cookies can be stolen via document.cookie.",
        "bounty_multiplier": 2.5,
        "attack_scenario": "1. Exploit XSS to run document.cookie\n2. Exfiltrate cookies to attacker server\n3. Use stolen session to access victim's account",
    },
    {
        "id": "cors_auth_endpoints",
        "name": "CORS Misconfig + Auth = Cross-Origin Data Theft",
        "requires": [
            {"type_contains": "CORS"},
            {"has_auth_endpoints": True},
        ],
        "impact": "critical",
        "description": "CORS misconfiguration on authenticated endpoints. Any website can make authenticated cross-origin requests and read the response, stealing user data.",
        "bounty_multiplier": 2.0,
        "attack_scenario": "1. Victim visits attacker's page while logged into target\n2. Attacker page makes fetch() to target API with credentials\n3. CORS allows reading the response\n4. Attacker extracts personal data, tokens, etc.",
    },
    {
        "id": "open_redirect_oauth",
        "name": "Open Redirect + OAuth = Account Takeover",
        "requires": [
            {"type_contains": "Open Redirect"},
            {"has_oauth": True},
        ],
        "impact": "critical",
        "description": "Open redirect in OAuth callback flow. Attacker can steal authorization codes/tokens by redirecting the OAuth callback to their server.",
        "bounty_multiplier": 3.0,
        "attack_scenario": "1. Attacker modifies OAuth redirect_uri to open redirect endpoint\n2. Redirect endpoint forwards to attacker's server\n3. Authorization code/token is sent to attacker\n4. Attacker exchanges code for victim's access token\n5. Full account takeover",
    },
    {
        "id": "ssrf_cloud_metadata",
        "name": "SSRF + Cloud Hosting = Server Compromise",
        "requires": [
            {"type_contains": "SSRF"},
            {"cloud_hosted": True},
        ],
        "impact": "critical",
        "description": "SSRF on a cloud-hosted application. Attacker can access cloud metadata endpoints to steal IAM credentials, leading to full infrastructure compromise.",
        "bounty_multiplier": 3.0,
        "attack_scenario": "1. Exploit SSRF to access http://169.254.169.254/latest/meta-data/\n2. Extract IAM role credentials\n3. Use credentials to access S3 buckets, databases, other AWS services\n4. Full cloud infrastructure compromise",
    },
    {
        "id": "idor_no_rate_limit",
        "name": "IDOR + No Rate Limiting = Mass Data Scraping",
        "requires": [
            {"type_contains": "IDOR"},
            {"type_contains": "Rate Limit"},
        ],
        "impact": "high",
        "description": "IDOR vulnerability with no rate limiting. Attacker can enumerate all user IDs and scrape all user data at scale.",
        "bounty_multiplier": 1.5,
        "attack_scenario": "1. Discover IDOR on user profile endpoint\n2. No rate limiting allows rapid enumeration\n3. Script iterates through all user IDs\n4. Extract all users' personal data",
    },
    {
        "id": "sqli_sensitive_data",
        "name": "SQL Injection + Sensitive Data = Full Breach",
        "requires": [
            {"type_contains": "SQL Injection"},
        ],
        "impact": "critical",
        "description": "SQL injection on an application that stores sensitive data. Full database extraction possible including credentials, PII, and financial data.",
        "bounty_multiplier": 2.0,
        "attack_scenario": "1. Exploit SQLi to enumerate databases and tables\n2. Extract user credentials (emails, hashed passwords)\n3. Extract PII (names, addresses, phone numbers)\n4. Potentially execute OS commands via xp_cmdshell/LOAD_FILE",
    },
    {
        "id": "redirect_ssrf_chain",
        "name": "Open Redirect + SSRF Params = Filter Bypass",
        "requires": [
            {"type_contains": "Open Redirect"},
            {"has_ssrf_params": True},
        ],
        "impact": "high",
        "description": "Open redirect can be used to bypass SSRF URL validation. The SSRF filter allows the domain but the redirect sends the request to an internal target.",
        "bounty_multiplier": 2.0,
        "attack_scenario": "1. Find SSRF parameter that validates domain whitelist\n2. Use open redirect on whitelisted domain as intermediary\n3. Redirect chains to internal IP/metadata endpoint\n4. Bypass SSRF filters completely",
    },
    {
        "id": "git_exposed_secrets",
        "name": "Exposed Git + Secrets in Code = Full Compromise",
        "requires": [
            {"type_contains": "Git"},
        ],
        "impact": "critical",
        "description": "Exposed .git repository likely contains hardcoded credentials, API keys, and internal configuration in commit history.",
        "bounty_multiplier": 2.0,
        "attack_scenario": "1. Download exposed .git directory\n2. Reconstruct full source code with git-dumper\n3. Search commit history for passwords, API keys, secrets\n4. Use discovered credentials to access internal systems",
    },
    {
        "id": "missing_auth_admin",
        "name": "Missing Auth on Admin = Unauthorized Admin Access",
        "requires": [
            {"type_contains": "Missing Authentication"},
            {"location_contains": "admin"},
        ],
        "impact": "critical",
        "description": "Admin panel accessible without authentication. Full administrative control over the application.",
        "bounty_multiplier": 2.5,
        "attack_scenario": "1. Navigate directly to admin endpoint\n2. No login required\n3. Full administrative access: manage users, modify data, change settings\n4. Potential for complete application takeover",
    },
    {
        "id": "env_file_rce",
        "name": "Exposed .env + DB Credentials = Database Breach",
        "requires": [
            {"type_contains": "Environment File"},
        ],
        "impact": "critical",
        "description": "Exposed .env file contains database credentials. If the database is accessible from the internet, this leads to full data breach.",
        "bounty_multiplier": 2.5,
        "attack_scenario": "1. Read .env file to extract DB_HOST, DB_USER, DB_PASSWORD\n2. Check if database port is open (3306, 5432, etc.)\n3. Connect directly to database\n4. Dump all tables and data",
    },
]


def evaluate_chains(findings: list[dict], passive_recon: dict = None) -> list[dict]:
    """
    Evaluate all possible chains from the current findings.
    Returns new chain findings that should be added to the report.
    """
    chains_found = []
    recon = passive_recon or {}

    # Build lookup sets
    finding_types = set()
    finding_locations = set()
    for f in findings:
        finding_types.add(f.get("type", "").lower())
        finding_locations.add(f.get("location", "").lower())

    # Extract context from passive recon
    tech = recon.get("technology", {})
    security_headers = tech.get("security_headers", {})
    cookies = tech.get("cookies", [])
    cdn = tech.get("cdn", "")

    has_auth = any("/login" in loc or "/auth" in loc or "/signin" in loc for loc in finding_locations)
    has_oauth = any("oauth" in loc or "authorize" in loc for loc in finding_locations)
    has_ssrf_params = any("url=" in loc or "src=" in loc or "path=" in loc for loc in finding_locations)
    is_cloud = any(c in cdn.lower() for c in ["aws", "cloudfront", "azure", "gcp"]) if cdn else False

    cookie_flags = set()
    for c in cookies:
        cookie_flags.update(c.get("flags", []))

    for rule in CHAIN_RULES:
        matched = True

        for req in rule["requires"]:
            if "type_contains" in req:
                search = req["type_contains"].lower()
                if not any(search in t for t in finding_types):
                    matched = False
                    break

            if "missing_header" in req:
                header = req["missing_header"]
                if security_headers.get(header, "") != "MISSING":
                    matched = False
                    break

            if "cookie_missing_flag" in req:
                flag = req["cookie_missing_flag"]
                if flag in cookie_flags:
                    matched = False
                    break

            if "has_auth_endpoints" in req and req["has_auth_endpoints"]:
                if not has_auth:
                    matched = False
                    break

            if "has_oauth" in req and req["has_oauth"]:
                if not has_oauth:
                    matched = False
                    break

            if "has_ssrf_params" in req and req["has_ssrf_params"]:
                if not has_ssrf_params:
                    matched = False
                    break

            if "cloud_hosted" in req and req["cloud_hosted"]:
                if not is_cloud:
                    matched = False
                    break

            if "location_contains" in req:
                search = req["location_contains"].lower()
                if not any(search in loc for loc in finding_locations):
                    matched = False
                    break

        if matched:
            chain = {
                "type": f"CHAIN: {rule['name']}",
                "severity": rule["impact"],
                "location": "Multiple endpoints (see chain details)",
                "evidence": rule["description"],
                "payload": "",
                "remediation": f"Fix the individual vulnerabilities that enable this chain.",
                "chain_id": rule["id"],
                "attack_scenario": rule.get("attack_scenario", ""),
                "bounty_multiplier": rule.get("bounty_multiplier", 1.0),
                "is_chain": True,
            }
            chains_found.append(chain)

    return chains_found
