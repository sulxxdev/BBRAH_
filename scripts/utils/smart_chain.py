import os, sys
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

"""
smart_chain.py - Auto-suggest attack chains from combined scan findings.

Analyzes findings from multiple scanners and suggests chained exploits
that combine two or more vulnerabilities for higher impact.
"""

import json
import hashlib
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A single vulnerability finding from any scanner."""
    finding_type: str          # e.g. "xss", "ssrf", "idor"
    url: str = ""
    parameter: str = ""
    severity: str = "P3"
    details: str = ""
    scanner: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def normalized_type(self) -> str:
        return self.finding_type.lower().strip().replace("-", "_").replace(" ", "_")


@dataclass
class ChainSuggestion:
    """A suggested attack chain combining two findings."""
    chain_id: str
    chain_name: str
    chain_description: str
    combined_severity: str          # P1-P5
    estimated_bounty: str           # e.g. "$3000-$10000"
    finding_a: Finding
    finding_b: Finding
    rule_name: str
    exploitation_steps: List[str]
    prerequisites: List[str] = field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    confidence: str = "medium"      # low / medium / high

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    def summary(self) -> str:
        return (
            f"[{self.combined_severity}] {self.chain_name}\n"
            f"  {self.chain_description}\n"
            f"  Bounty estimate: {self.estimated_bounty}\n"
            f"  Confidence: {self.confidence}\n"
            f"  Steps: {len(self.exploitation_steps)}"
        )


# ---------------------------------------------------------------------------
# Chain rules (30+)
# ---------------------------------------------------------------------------

RULES: List[Dict[str, Any]] = [
    # 1
    {
        "finding_a_type": "xss",
        "finding_b_type": "no_csp",
        "chain_name": "session_hijack_via_xss",
        "chain_description": "XSS combined with missing Content-Security-Policy allows session cookie theft via injected script.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$10000",
        "exploitation_steps": [
            "Identify the XSS injection point and confirm it fires in a victim browser.",
            "Verify the target lacks a Content-Security-Policy header that would block inline scripts.",
            "Craft a payload that reads document.cookie and exfiltrates to attacker-controlled server.",
            "Deliver the XSS link to the victim (phishing, stored context, etc.).",
            "Receive the session cookie and replay it to hijack the victim session.",
            "Demonstrate access to victim account resources."
        ],
        "prerequisites": ["Session cookies must not have HttpOnly flag, OR use fetch-based exfil"],
        "impact": "Full account takeover via session hijacking",
        "remediation": "Deploy strict CSP, set HttpOnly/Secure on session cookies, fix XSS.",
        "confidence": "high"
    },
    # 2
    {
        "finding_a_type": "ssrf",
        "finding_b_type": "cloud_metadata",
        "chain_name": "credential_theft_via_ssrf",
        "chain_description": "SSRF targeting cloud metadata endpoint (169.254.169.254) to steal IAM credentials.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$20000",
        "exploitation_steps": [
            "Confirm the SSRF allows requests to internal IPs (169.254.169.254).",
            "Send SSRF request to http://169.254.169.254/latest/meta-data/iam/security-credentials/.",
            "Retrieve the IAM role name from the response.",
            "Fetch temporary credentials (AccessKeyId, SecretAccessKey, Token).",
            "Use AWS CLI with stolen credentials to enumerate accessible resources.",
            "Demonstrate impact (S3 bucket access, EC2 control, etc.)."
        ],
        "prerequisites": ["Application runs on AWS/GCP/Azure with metadata service enabled", "IMDSv2 not enforced"],
        "impact": "Cloud infrastructure compromise, lateral movement, data exfiltration",
        "remediation": "Block metadata IP in SSRF handlers, enforce IMDSv2, use network policies.",
        "confidence": "high"
    },
    # 3
    {
        "finding_a_type": "idor",
        "finding_b_type": "email_change",
        "chain_name": "account_takeover_via_idor_email_change",
        "chain_description": "IDOR on user profile endpoint allows changing another user's email, leading to ATO via password reset.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Identify the IDOR-vulnerable endpoint (e.g. PUT /api/users/{id}/profile).",
            "Change the target user's email to an attacker-controlled address.",
            "Trigger a password reset on the target account.",
            "Receive the reset link at the attacker email.",
            "Complete password reset and log in as the victim.",
            "Demonstrate full account access."
        ],
        "prerequisites": ["Email change does not require current password re-entry"],
        "impact": "Full account takeover of any user",
        "remediation": "Enforce authorization checks, require password confirmation for email changes.",
        "confidence": "high"
    },
    # 4
    {
        "finding_a_type": "open_redirect",
        "finding_b_type": "oauth_flow",
        "chain_name": "oauth_token_theft_via_redirect",
        "chain_description": "Open redirect in OAuth callback steals authorization codes or tokens by redirecting to attacker site.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$10000",
        "exploitation_steps": [
            "Identify the open redirect on the OAuth callback/redirect_uri parameter.",
            "Craft a malicious OAuth authorization URL with redirect_uri pointing to attacker domain.",
            "Victim clicks the crafted link and authenticates normally.",
            "OAuth provider redirects victim to attacker site with auth code/token in URL.",
            "Attacker captures the token and exchanges it for an access token.",
            "Use the access token to impersonate the victim."
        ],
        "prerequisites": ["OAuth provider does not strictly validate redirect_uri"],
        "impact": "Account takeover via stolen OAuth tokens",
        "remediation": "Strict redirect_uri validation, use exact match, no open redirects on auth endpoints.",
        "confidence": "high"
    },
    # 5
    {
        "finding_a_type": "sqli",
        "finding_b_type": "admin_table",
        "chain_name": "admin_takeover_via_sqli",
        "chain_description": "SQL injection used to extract admin credentials from admin/users table, leading to admin panel takeover.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$25000",
        "exploitation_steps": [
            "Confirm SQL injection and determine database type (MySQL, PostgreSQL, etc.).",
            "Enumerate database tables and locate admin/users table.",
            "Extract admin usernames and password hashes.",
            "Crack password hashes offline (hashcat/john).",
            "Log in to the admin panel with recovered credentials.",
            "Demonstrate admin-level access and potential for further damage."
        ],
        "prerequisites": ["Admin panel is accessible", "Passwords are crackable or stored in plaintext"],
        "impact": "Full admin takeover, access to all user data, system configuration",
        "remediation": "Fix SQLi, use parameterized queries, hash passwords with bcrypt/argon2.",
        "confidence": "high"
    },
    # 6
    {
        "finding_a_type": "file_upload",
        "finding_b_type": "no_validation",
        "chain_name": "rce_via_unrestricted_upload",
        "chain_description": "File upload with no server-side validation allows uploading web shells for remote code execution.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$30000",
        "exploitation_steps": [
            "Identify the file upload endpoint and test extension restrictions.",
            "Upload a web shell (e.g. PHP, JSP, ASPX) with a valid extension.",
            "Determine the upload directory path via response or directory brute-force.",
            "Access the uploaded shell via its URL.",
            "Execute system commands through the web shell.",
            "Demonstrate code execution (whoami, id, read /etc/passwd)."
        ],
        "prerequisites": ["Server executes uploaded files", "Upload directory is web-accessible"],
        "impact": "Remote code execution on the server",
        "remediation": "Whitelist allowed extensions, store uploads outside webroot, disable execution.",
        "confidence": "high"
    },
    # 7
    {
        "finding_a_type": "race_condition",
        "finding_b_type": "payment_endpoint",
        "chain_name": "double_spend_via_race",
        "chain_description": "Race condition on payment processing allows double-spending credits or completing transactions twice.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Identify the payment/checkout endpoint with race condition potential.",
            "Prepare multiple identical payment requests with the same idempotency context.",
            "Send all requests simultaneously (parallel HTTP connections).",
            "Verify that balance was deducted once but goods/services delivered multiple times.",
            "Calculate the financial impact of the double-spend.",
            "Document the timing window and success rate."
        ],
        "prerequisites": ["No server-side idempotency or distributed locking"],
        "impact": "Financial loss, free goods/services, balance manipulation",
        "remediation": "Implement idempotency keys, database-level locking, atomic transactions.",
        "confidence": "medium"
    },
    # 8
    {
        "finding_a_type": "jwt_none_alg",
        "finding_b_type": "role_claim",
        "chain_name": "privilege_escalation_via_jwt",
        "chain_description": "JWT accepts 'none' algorithm, allowing token forgery to escalate role claims to admin.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Decode the current JWT and identify the role/permission claims.",
            "Modify the header to set alg: 'none'.",
            "Change the role claim to 'admin' or highest privilege level.",
            "Remove the signature (empty string after the last dot).",
            "Send requests with the forged token.",
            "Verify admin-level access is granted."
        ],
        "prerequisites": ["Server accepts JWT with 'none' algorithm"],
        "impact": "Privilege escalation to admin, full system access",
        "remediation": "Reject 'none' algorithm, validate JWT signatures strictly, use allowlist for algorithms.",
        "confidence": "high"
    },
    # 9
    {
        "finding_a_type": "cors_wildcard",
        "finding_b_type": "auth_cookie",
        "chain_name": "data_theft_via_cors",
        "chain_description": "Wildcard CORS with credentials allowed enables cross-origin data theft from authenticated endpoints.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$8000",
        "exploitation_steps": [
            "Confirm CORS returns Access-Control-Allow-Origin: * or reflects arbitrary origin.",
            "Verify Access-Control-Allow-Credentials: true is set.",
            "Create a malicious page that makes fetch() requests to the target API.",
            "Include credentials: 'include' in the fetch options.",
            "Host the malicious page and trick the victim into visiting it.",
            "Exfiltrate the API response data (profile info, tokens, etc.)."
        ],
        "prerequisites": ["Victim must be authenticated and visit attacker page"],
        "impact": "Theft of sensitive user data, potential account takeover",
        "remediation": "Never combine wildcard origin with credentials, validate origins strictly.",
        "confidence": "high"
    },
    # 10
    {
        "finding_a_type": "subdomain_takeover",
        "finding_b_type": "cookie_scope",
        "chain_name": "session_hijack_via_subdomain_takeover",
        "chain_description": "Taken-over subdomain can set cookies scoped to parent domain, hijacking sessions.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$12000",
        "exploitation_steps": [
            "Confirm the subdomain is claimable (dangling CNAME, unclaimed S3 bucket, etc.).",
            "Claim the subdomain and deploy a controlled page.",
            "Set a cookie scoped to .example.com from the subdomain.",
            "Override the victim's session cookie with an attacker-controlled session.",
            "Victim's browser sends the attacker-set cookie to the main application.",
            "Attacker logs in with the known session to access victim data."
        ],
        "prerequisites": ["Cookies are scoped to parent domain", "Subdomain is claimable"],
        "impact": "Session hijacking for all users of the main application",
        "remediation": "Remove dangling DNS records, use __Host- cookie prefix, scope cookies strictly.",
        "confidence": "high"
    },
    # 11
    {
        "finding_a_type": "graphql_introspection",
        "finding_b_type": "idor",
        "chain_name": "mass_data_exfiltration_via_graphql",
        "chain_description": "GraphQL introspection reveals schema; combined with IDOR allows mass exfiltration of user data.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Run introspection query to discover all types, queries, and mutations.",
            "Identify queries that accept user IDs or object IDs as arguments.",
            "Test IDOR by querying other users' data with manipulated IDs.",
            "Script enumeration to iterate over IDs and collect data.",
            "Aggregate exfiltrated data to demonstrate mass impact.",
            "Document the data types exposed (PII, financial, etc.)."
        ],
        "prerequisites": ["Introspection is enabled in production", "No per-field authorization"],
        "impact": "Mass exfiltration of sensitive user data",
        "remediation": "Disable introspection in production, implement per-field authorization.",
        "confidence": "high"
    },
    # 12
    {
        "finding_a_type": "ssti",
        "finding_b_type": "eval_function",
        "chain_name": "rce_via_ssti",
        "chain_description": "Server-side template injection combined with eval/exec capabilities leads to remote code execution.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$25000",
        "exploitation_steps": [
            "Confirm SSTI by injecting template expressions (e.g. {{7*7}} returns 49).",
            "Identify the template engine (Jinja2, Twig, Freemarker, etc.).",
            "Craft a payload to access Python/language runtime (e.g. __class__.__mro__).",
            "Chain to subprocess.Popen or os.system for command execution.",
            "Execute proof-of-concept command (id, whoami).",
            "Demonstrate ability to read files, reverse shell, etc."
        ],
        "prerequisites": ["User input rendered in server-side templates without sanitization"],
        "impact": "Remote code execution on the server",
        "remediation": "Use sandboxed template engines, never pass raw user input to templates.",
        "confidence": "high"
    },
    # 13
    {
        "finding_a_type": "csrf",
        "finding_b_type": "password_change",
        "chain_name": "account_takeover_via_csrf_password",
        "chain_description": "CSRF on password change endpoint (no current password required) enables ATO.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$10000",
        "exploitation_steps": [
            "Confirm the password change endpoint lacks CSRF protection.",
            "Verify the endpoint does not require the current password.",
            "Create a malicious HTML page with an auto-submitting form targeting the endpoint.",
            "Host the page and deliver it to the victim.",
            "Victim's browser submits the password change request with their session.",
            "Log in with the new password to demonstrate ATO."
        ],
        "prerequisites": ["No CSRF token", "No current password verification"],
        "impact": "Account takeover of any user who visits attacker page",
        "remediation": "Implement CSRF tokens, require current password for changes.",
        "confidence": "high"
    },
    # 14
    {
        "finding_a_type": "info_leak",
        "finding_b_type": "brute_force",
        "chain_name": "account_access_via_info_leak",
        "chain_description": "Information leakage reveals usernames/emails; combined with no rate limiting enables brute-force account access.",
        "combined_severity": "P2",
        "estimated_bounty": "$1000-$5000",
        "exploitation_steps": [
            "Collect leaked user identifiers (emails, usernames) from the info leak.",
            "Confirm the login endpoint has no rate limiting or account lockout.",
            "Prepare a password list (common passwords, credential stuffing list).",
            "Brute-force login for each discovered user.",
            "Document successful logins and access levels.",
            "Calculate the percentage of accounts compromised."
        ],
        "prerequisites": ["No rate limiting on login", "Weak password policy"],
        "impact": "Unauthorized access to user accounts",
        "remediation": "Fix info leaks, implement rate limiting, enforce strong passwords, add MFA.",
        "confidence": "medium"
    },
    # 15
    {
        "finding_a_type": "xxe",
        "finding_b_type": "ssrf",
        "chain_name": "internal_network_scan_via_xxe",
        "chain_description": "XXE injection used to perform SSRF and scan internal network services.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Confirm XXE by reading a local file (e.g. /etc/passwd via file:// protocol).",
            "Craft XXE payloads using http:// to probe internal IP ranges.",
            "Scan common internal services (databases, caches, admin panels).",
            "Map the internal network topology from response timing and errors.",
            "Attempt to access cloud metadata (169.254.169.254).",
            "Document all discovered internal services and data accessed."
        ],
        "prerequisites": ["XML parser processes external entities"],
        "impact": "Internal network reconnaissance, data exfiltration, cloud credential theft",
        "remediation": "Disable external entities in XML parsers, use JSON where possible.",
        "confidence": "high"
    },
    # 16
    {
        "finding_a_type": "xss",
        "finding_b_type": "csrf",
        "chain_name": "wormable_xss_csrf_combo",
        "chain_description": "Stored XSS triggers CSRF actions on behalf of every viewer, creating a self-propagating worm.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$20000",
        "exploitation_steps": [
            "Identify stored XSS location (comments, profile, messages).",
            "Identify a sensitive CSRF-able action (post creation, profile update).",
            "Craft XSS payload that auto-submits the CSRF action using fetch().",
            "Include self-replication: the CSRF action injects the same XSS payload.",
            "Trigger the initial XSS and observe propagation.",
            "Document the blast radius and propagation speed."
        ],
        "prerequisites": ["Stored XSS context", "CSRF-able state-changing action"],
        "impact": "Self-propagating worm affecting all users who view infected content",
        "remediation": "Fix XSS, implement CSRF tokens, deploy CSP.",
        "confidence": "high"
    },
    # 17
    {
        "finding_a_type": "sqli",
        "finding_b_type": "file_read",
        "chain_name": "source_code_theft_via_sqli",
        "chain_description": "SQL injection with FILE privilege reads application source code from disk.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Confirm SQLi and determine if LOAD_FILE() or equivalent is available.",
            "Read known files (/etc/passwd, web.config, application.properties).",
            "Determine the web application root directory.",
            "Read application source code files to find hardcoded secrets.",
            "Extract database credentials, API keys, and encryption keys.",
            "Demonstrate the full chain from SQLi to secret extraction."
        ],
        "prerequisites": ["Database user has FILE privilege", "Known file paths"],
        "impact": "Source code disclosure, secret extraction, further exploitation",
        "remediation": "Fix SQLi, revoke FILE privilege from app database user.",
        "confidence": "medium"
    },
    # 18
    {
        "finding_a_type": "idor",
        "finding_b_type": "file_download",
        "chain_name": "sensitive_file_download_via_idor",
        "chain_description": "IDOR on file download endpoint allows downloading other users' private files.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$8000",
        "exploitation_steps": [
            "Identify the file download endpoint with sequential or guessable file IDs.",
            "Enumerate file IDs to discover other users' files.",
            "Download files belonging to other users.",
            "Categorize the sensitivity of accessed files (ID documents, contracts, etc.).",
            "Demonstrate mass download capability.",
            "Calculate the total number of accessible files."
        ],
        "prerequisites": ["File IDs are sequential or guessable"],
        "impact": "Mass disclosure of private user files",
        "remediation": "Implement authorization checks, use UUIDs for file references.",
        "confidence": "high"
    },
    # 19
    {
        "finding_a_type": "api_key_leak",
        "finding_b_type": "admin_api",
        "chain_name": "admin_api_abuse_via_leaked_key",
        "chain_description": "Leaked API key grants access to admin-level API endpoints.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Extract the leaked API key from source code, JS files, or error messages.",
            "Identify admin API endpoints from documentation or JS files.",
            "Authenticate to admin endpoints using the leaked key.",
            "Enumerate admin capabilities (user management, config changes).",
            "Demonstrate admin-level actions (create admin user, modify settings).",
            "Document the full scope of access granted by the key."
        ],
        "prerequisites": ["API key has admin-level permissions"],
        "impact": "Full admin access to the application",
        "remediation": "Rotate the leaked key, implement key scoping, remove from client-side code.",
        "confidence": "high"
    },
    # 20
    {
        "finding_a_type": "path_traversal",
        "finding_b_type": "config_file",
        "chain_name": "secret_extraction_via_path_traversal",
        "chain_description": "Path traversal reads configuration files containing database credentials and API secrets.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$12000",
        "exploitation_steps": [
            "Confirm path traversal by reading /etc/passwd or equivalent.",
            "Target known config file locations (.env, config.php, application.yml).",
            "Extract database connection strings with credentials.",
            "Extract third-party API keys and secrets.",
            "Demonstrate access to the database or third-party services.",
            "Document all secrets discovered and their access scope."
        ],
        "prerequisites": ["Application runs with permissions to read config files"],
        "impact": "Database access, third-party service abuse, full system compromise",
        "remediation": "Fix path traversal, store secrets in vault, restrict file permissions.",
        "confidence": "high"
    },
    # 21
    {
        "finding_a_type": "jwt_weak_secret",
        "finding_b_type": "user_id_claim",
        "chain_name": "mass_impersonation_via_jwt",
        "chain_description": "Weak JWT secret allows forging tokens for any user, enabling mass impersonation.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$20000",
        "exploitation_steps": [
            "Crack the JWT secret using hashcat or jwt_tool with a wordlist.",
            "Decode an existing token to understand the claim structure.",
            "Forge tokens with different user_id claims.",
            "Access the application as multiple different users.",
            "Demonstrate access to admin accounts.",
            "Document the ability to impersonate any user."
        ],
        "prerequisites": ["JWT secret is weak/common enough to crack"],
        "impact": "Mass user impersonation, complete authentication bypass",
        "remediation": "Use strong random secrets (256+ bits), consider asymmetric algorithms.",
        "confidence": "high"
    },
    # 22
    {
        "finding_a_type": "nosql_injection",
        "finding_b_type": "auth_bypass",
        "chain_name": "auth_bypass_via_nosql",
        "chain_description": "NoSQL injection on login endpoint bypasses authentication entirely.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Identify NoSQL injection on login (e.g. {\"$gt\": \"\"} in password field).",
            "Bypass authentication to log in as the first user in the collection.",
            "Enumerate users by combining with $regex operator.",
            "Target admin accounts specifically.",
            "Demonstrate full admin access.",
            "Document the injection technique and affected endpoints."
        ],
        "prerequisites": ["MongoDB or similar NoSQL backend", "No input sanitization"],
        "impact": "Complete authentication bypass, admin access",
        "remediation": "Sanitize inputs, use parameterized queries, validate types.",
        "confidence": "high"
    },
    # 23
    {
        "finding_a_type": "websocket_no_auth",
        "finding_b_type": "sensitive_data_stream",
        "chain_name": "data_interception_via_websocket",
        "chain_description": "Unauthenticated WebSocket connection leaks real-time sensitive data.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$8000",
        "exploitation_steps": [
            "Connect to the WebSocket endpoint without authentication tokens.",
            "Subscribe to data channels/rooms if applicable.",
            "Monitor incoming messages for sensitive data.",
            "Demonstrate access to other users' real-time data.",
            "Document the types of data exposed (messages, transactions, etc.).",
            "Show persistence -- data streams continuously without timeout."
        ],
        "prerequisites": ["WebSocket endpoint lacks authentication"],
        "impact": "Real-time interception of sensitive user data",
        "remediation": "Require authentication on WebSocket connections, validate origin.",
        "confidence": "medium"
    },
    # 24
    {
        "finding_a_type": "host_header_injection",
        "finding_b_type": "password_reset",
        "chain_name": "password_reset_poisoning",
        "chain_description": "Host header injection in password reset sends reset link to attacker-controlled domain.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$10000",
        "exploitation_steps": [
            "Trigger password reset for a target user.",
            "Intercept the request and modify the Host header to attacker domain.",
            "The application generates a reset link using the injected Host header.",
            "Victim receives email with reset link pointing to attacker domain.",
            "Victim clicks the link; attacker captures the reset token.",
            "Use the token on the real site to reset the victim's password."
        ],
        "prerequisites": ["App uses Host header to build reset URLs", "Victim clicks the link"],
        "impact": "Account takeover via password reset poisoning",
        "remediation": "Hardcode the application URL, ignore Host header for link generation.",
        "confidence": "medium"
    },
    # 25
    {
        "finding_a_type": "cache_poisoning",
        "finding_b_type": "xss",
        "chain_name": "mass_xss_via_cache_poisoning",
        "chain_description": "Web cache poisoning delivers XSS payload to all users accessing the cached page.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$20000",
        "exploitation_steps": [
            "Identify unkeyed headers/parameters that influence the response.",
            "Inject XSS payload via the unkeyed input.",
            "Trigger the cache to store the poisoned response.",
            "Verify subsequent visitors receive the XSS payload.",
            "Demonstrate the blast radius (all visitors to the cached URL).",
            "Document the cache TTL and affected pages."
        ],
        "prerequisites": ["CDN or reverse proxy caching", "Unkeyed input reflected in response"],
        "impact": "Mass XSS affecting all visitors to cached pages",
        "remediation": "Key all inputs that influence response, sanitize outputs, vary cache properly.",
        "confidence": "medium"
    },
    # 26
    {
        "finding_a_type": "rate_limit_bypass",
        "finding_b_type": "otp_endpoint",
        "chain_name": "otp_brute_force",
        "chain_description": "Missing or bypassable rate limiting on OTP verification allows brute-forcing 2FA codes.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$8000",
        "exploitation_steps": [
            "Identify the OTP verification endpoint.",
            "Confirm rate limiting is absent or bypassable (IP rotation, header manipulation).",
            "Calculate the keyspace (e.g. 6-digit = 1,000,000 combinations).",
            "Script parallel OTP guessing with rotation strategy.",
            "Demonstrate successful 2FA bypass within practical timeframe.",
            "Document the bypass technique and timing."
        ],
        "prerequisites": ["OTP is numeric and short (4-6 digits)", "No lockout after failures"],
        "impact": "2FA bypass, account takeover despite MFA",
        "remediation": "Implement rate limiting on OTP endpoint, add lockout, increase OTP length.",
        "confidence": "medium"
    },
    # 27
    {
        "finding_a_type": "prototype_pollution",
        "finding_b_type": "admin_check",
        "chain_name": "privilege_escalation_via_prototype_pollution",
        "chain_description": "Prototype pollution overwrites isAdmin property on Object prototype, granting admin access.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Identify the prototype pollution vector (merge, deep-extend, etc.).",
            "Determine the property name used for admin checks (isAdmin, role, etc.).",
            "Inject __proto__.isAdmin = true via the pollution vector.",
            "Verify that subsequent authorization checks now pass.",
            "Access admin-only features and endpoints.",
            "Document the full chain from pollution to privilege escalation."
        ],
        "prerequisites": ["Server-side JavaScript (Node.js)", "Property-based authorization checks"],
        "impact": "Privilege escalation to admin",
        "remediation": "Use Object.create(null) for lookups, freeze prototypes, validate input shapes.",
        "confidence": "medium"
    },
    # 28
    {
        "finding_a_type": "insecure_deserialization",
        "finding_b_type": "class_instantiation",
        "chain_name": "rce_via_deserialization",
        "chain_description": "Insecure deserialization allows crafting malicious objects that execute code on instantiation.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$25000",
        "exploitation_steps": [
            "Identify the deserialization format (Java serialized, Python pickle, PHP unserialize).",
            "Find available gadget chains in the application's classpath/dependencies.",
            "Craft a malicious serialized object using ysoserial or equivalent.",
            "Send the payload to the deserialization endpoint.",
            "Achieve command execution via the gadget chain.",
            "Demonstrate with a proof-of-concept command."
        ],
        "prerequisites": ["Untrusted data deserialized without validation", "Gadget classes available"],
        "impact": "Remote code execution on the server",
        "remediation": "Avoid deserializing untrusted data, use allowlists, sign serialized data.",
        "confidence": "medium"
    },
    # 29
    {
        "finding_a_type": "crlf_injection",
        "finding_b_type": "session_cookie",
        "chain_name": "session_fixation_via_crlf",
        "chain_description": "CRLF injection in HTTP headers allows setting arbitrary cookies for session fixation.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$8000",
        "exploitation_steps": [
            "Confirm CRLF injection by injecting Set-Cookie header.",
            "Craft a URL that sets a known session cookie via CRLF.",
            "Send the crafted URL to the victim.",
            "Victim's browser sets the attacker-controlled session cookie.",
            "Wait for the victim to log in (session is now known to attacker).",
            "Use the known session to access the authenticated victim session."
        ],
        "prerequisites": ["CRLF injection point in a redirected URL or header reflection"],
        "impact": "Session fixation, account hijacking",
        "remediation": "Sanitize CRLF characters in header values, regenerate sessions on login.",
        "confidence": "medium"
    },
    # 30
    {
        "finding_a_type": "graphql_mutation",
        "finding_b_type": "no_auth_check",
        "chain_name": "unauthorized_data_mutation_via_graphql",
        "chain_description": "GraphQL mutations lack authorization, allowing any user to modify data of other users.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$12000",
        "exploitation_steps": [
            "Discover mutations via introspection or schema documentation.",
            "Identify mutations that modify user data (updateUser, deletePost, etc.).",
            "Call mutations with another user's ID without additional auth tokens.",
            "Demonstrate data modification (change email, delete content, etc.).",
            "Show horizontal escalation (modify any user's data).",
            "Document affected mutations and their impact."
        ],
        "prerequisites": ["GraphQL mutations exposed without per-mutation auth"],
        "impact": "Unauthorized modification/deletion of any user's data",
        "remediation": "Implement per-mutation authorization, validate ownership.",
        "confidence": "high"
    },
    # 31
    {
        "finding_a_type": "s3_bucket_public",
        "finding_b_type": "pii_data",
        "chain_name": "mass_pii_exfil_via_public_bucket",
        "chain_description": "Publicly accessible S3 bucket contains PII data (user records, documents, backups).",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$20000",
        "exploitation_steps": [
            "Enumerate the public S3 bucket contents (aws s3 ls).",
            "Identify files containing PII (CSV exports, database backups, user uploads).",
            "Download sample files to verify PII content.",
            "Categorize the PII types (SSN, financial, medical, etc.).",
            "Estimate the total number of affected individuals.",
            "Document the regulatory impact (GDPR, HIPAA, etc.)."
        ],
        "prerequisites": ["S3 bucket has public read access", "Contains sensitive data"],
        "impact": "Mass data breach, regulatory violations, identity theft risk",
        "remediation": "Restrict bucket access, enable bucket policies, audit permissions.",
        "confidence": "high"
    },
    # 32
    {
        "finding_a_type": "dns_rebinding",
        "finding_b_type": "internal_service",
        "chain_name": "internal_service_access_via_dns_rebinding",
        "chain_description": "DNS rebinding bypasses same-origin policy to access internal services from victim's browser.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$10000",
        "exploitation_steps": [
            "Set up a DNS rebinding domain that alternates between external and internal IPs.",
            "Host a page on the rebinding domain that makes API calls after DNS TTL expires.",
            "Victim visits the attacker page; initial DNS resolves to attacker IP.",
            "After TTL expires, DNS resolves to internal IP (e.g. 127.0.0.1).",
            "JavaScript on the page now makes same-origin requests to internal services.",
            "Exfiltrate responses from internal services."
        ],
        "prerequisites": ["Internal services accessible from victim's network", "Low DNS TTL"],
        "impact": "Access to internal services, potential RCE on local services",
        "remediation": "Validate Host headers, use DNS pinning, authenticate internal services.",
        "confidence": "low"
    },
    # 33
    {
        "finding_a_type": "xss",
        "finding_b_type": "service_worker",
        "chain_name": "persistent_xss_via_service_worker",
        "chain_description": "XSS used to register a malicious service worker that persists beyond the XSS context.",
        "combined_severity": "P1",
        "estimated_bounty": "$3000-$15000",
        "exploitation_steps": [
            "Confirm XSS and verify the application serves pages over HTTPS.",
            "Craft a service worker script that intercepts all fetch events.",
            "Use XSS to register the malicious service worker.",
            "The service worker persists even after the XSS is patched.",
            "Intercept and modify all requests/responses for the origin.",
            "Demonstrate persistent credential theft and content manipulation."
        ],
        "prerequisites": ["HTTPS context", "Service worker scope matches target"],
        "impact": "Persistent man-in-the-browser attack surviving XSS patch",
        "remediation": "Fix XSS, audit registered service workers, implement CSP.",
        "confidence": "medium"
    },
    # 34
    {
        "finding_a_type": "request_smuggling",
        "finding_b_type": "access_control",
        "chain_name": "access_control_bypass_via_smuggling",
        "chain_description": "HTTP request smuggling bypasses front-end access controls to reach restricted back-end endpoints.",
        "combined_severity": "P1",
        "estimated_bounty": "$5000-$25000",
        "exploitation_steps": [
            "Identify request smuggling type (CL.TE, TE.CL, TE.TE).",
            "Craft a smuggled request targeting restricted admin endpoints.",
            "Send the smuggled request through the front-end proxy.",
            "Front-end sees an innocent request; back-end processes the smuggled admin request.",
            "Verify admin endpoint response in the smuggled reply.",
            "Document the bypassed access controls and accessible endpoints."
        ],
        "prerequisites": ["Front-end/back-end desync", "Different HTTP parsing behavior"],
        "impact": "Bypass WAF/access controls, access restricted functionality",
        "remediation": "Normalize HTTP parsing, reject ambiguous requests, use HTTP/2 end-to-end.",
        "confidence": "medium"
    },
    # 35
    {
        "finding_a_type": "oauth_scope_upgrade",
        "finding_b_type": "token_exchange",
        "chain_name": "privilege_escalation_via_oauth_scope",
        "chain_description": "OAuth scope can be upgraded during token exchange, granting more permissions than user authorized.",
        "combined_severity": "P2",
        "estimated_bounty": "$2000-$10000",
        "exploitation_steps": [
            "Request an OAuth token with minimal scopes.",
            "During token exchange, add additional scopes to the request.",
            "Verify the returned token has elevated scopes.",
            "Access resources beyond the originally authorized scope.",
            "Demonstrate access to sensitive data or admin functions.",
            "Document the scope escalation path."
        ],
        "prerequisites": ["OAuth server does not validate scopes against original authorization"],
        "impact": "Unauthorized access to protected resources",
        "remediation": "Validate scopes strictly during token exchange, compare with original grant.",
        "confidence": "medium"
    },
]


# ---------------------------------------------------------------------------
# Aliases - maps common finding type names to canonical form
# ---------------------------------------------------------------------------

TYPE_ALIASES: Dict[str, str] = {
    "reflected_xss": "xss",
    "stored_xss": "xss",
    "dom_xss": "xss",
    "cross_site_scripting": "xss",
    "sql_injection": "sqli",
    "blind_sqli": "sqli",
    "time_based_sqli": "sqli",
    "server_side_request_forgery": "ssrf",
    "blind_ssrf": "ssrf",
    "insecure_direct_object_reference": "idor",
    "broken_access_control": "idor",
    "missing_csp": "no_csp",
    "content_security_policy": "no_csp",
    "cloud_meta": "cloud_metadata",
    "aws_metadata": "cloud_metadata",
    "gcp_metadata": "cloud_metadata",
    "azure_metadata": "cloud_metadata",
    "metadata_endpoint": "cloud_metadata",
    "unrestricted_upload": "file_upload",
    "arbitrary_upload": "file_upload",
    "no_upload_validation": "no_validation",
    "missing_validation": "no_validation",
    "jwt_alg_none": "jwt_none_alg",
    "jwt_none": "jwt_none_alg",
    "cors_misconfiguration": "cors_wildcard",
    "cors_any_origin": "cors_wildcard",
    "cookies_on_parent_domain": "cookie_scope",
    "wide_cookie_scope": "cookie_scope",
    "graphql_enabled_introspection": "graphql_introspection",
    "template_injection": "ssti",
    "server_side_template_injection": "ssti",
    "cross_site_request_forgery": "csrf",
    "information_disclosure": "info_leak",
    "information_leakage": "info_leak",
    "no_rate_limit": "brute_force",
    "missing_rate_limit": "brute_force",
    "xml_external_entity": "xxe",
    "race": "race_condition",
    "toctou": "race_condition",
    "payment": "payment_endpoint",
    "checkout": "payment_endpoint",
    "subdomain_dangling": "subdomain_takeover",
    "dangling_cname": "subdomain_takeover",
    "open_redirect_to_oauth": "oauth_flow",
    "oauth_redirect": "oauth_flow",
    "admin_credentials": "admin_table",
    "users_table": "admin_table",
    "password_reset": "password_change",
    "change_password": "password_change",
    "email_change_endpoint": "email_change",
    "change_email": "email_change",
    "eval": "eval_function",
    "eval_enabled": "eval_function",
    "leaked_api_key": "api_key_leak",
    "exposed_api_key": "api_key_leak",
    "admin_endpoint": "admin_api",
    "admin_panel": "admin_api",
    "lfi": "path_traversal",
    "directory_traversal": "path_traversal",
    "configuration_file": "config_file",
    "dotenv": "config_file",
    "weak_jwt_secret": "jwt_weak_secret",
    "crackable_jwt": "jwt_weak_secret",
    "user_id_in_jwt": "user_id_claim",
    "jwt_user_claim": "user_id_claim",
    "nosql": "nosql_injection",
    "mongodb_injection": "nosql_injection",
    "login_bypass": "auth_bypass",
    "authentication_bypass": "auth_bypass",
    "unauthenticated_websocket": "websocket_no_auth",
    "ws_no_auth": "websocket_no_auth",
    "realtime_data": "sensitive_data_stream",
    "live_data_stream": "sensitive_data_stream",
    "host_header": "host_header_injection",
    "header_injection": "crlf_injection",
    "http_response_splitting": "crlf_injection",
    "session_token": "session_cookie",
    "deserialization": "insecure_deserialization",
    "pickle": "insecure_deserialization",
    "java_deserialization": "insecure_deserialization",
    "gadget_chain": "class_instantiation",
    "public_s3": "s3_bucket_public",
    "open_bucket": "s3_bucket_public",
    "personal_data": "pii_data",
    "user_pii": "pii_data",
    "cache_deception": "cache_poisoning",
    "web_cache_poisoning": "cache_poisoning",
    "sw_registration": "service_worker",
    "smuggling": "request_smuggling",
    "http_smuggling": "request_smuggling",
    "acl_bypass": "access_control",
    "waf_bypass": "access_control",
    "scope_escalation": "oauth_scope_upgrade",
    "oauth_token": "token_exchange",
    "otp": "otp_endpoint",
    "2fa_endpoint": "otp_endpoint",
    "mfa_endpoint": "otp_endpoint",
    "no_rate_limit_otp": "rate_limit_bypass",
    "proto_pollution": "prototype_pollution",
    "pp": "prototype_pollution",
    "admin_flag": "admin_check",
    "is_admin": "admin_check",
    "graphql_write": "graphql_mutation",
    "mutation_no_auth": "no_auth_check",
    "missing_authorization": "no_auth_check",
    "file_access": "file_download",
    "download_endpoint": "file_download",
    "lfi_rfi": "file_read",
    "arbitrary_file_read": "file_read",
    "dns_rebind": "dns_rebinding",
    "rebinding": "dns_rebinding",
    "internal_api": "internal_service",
    "localhost_service": "internal_service",
    "role": "role_claim",
    "privilege_claim": "role_claim",
}


# ---------------------------------------------------------------------------
# Core engine
# ---------------------------------------------------------------------------

def _normalize_type(finding_type: str) -> str:
    """Normalize a finding type to its canonical form."""
    t = finding_type.lower().strip().replace("-", "_").replace(" ", "_")
    return TYPE_ALIASES.get(t, t)


def _make_chain_id(rule: Dict, finding_a: Finding, finding_b: Finding) -> str:
    """Generate a deterministic chain ID."""
    raw = f"{rule['chain_name']}:{finding_a.url}:{finding_a.parameter}:{finding_b.url}:{finding_b.parameter}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _match_findings_to_rule(rule: Dict, findings: List[Finding]) -> List[tuple]:
    """Find all pairs of findings that match a rule. Returns (finding_a, finding_b) tuples."""
    type_a = rule["finding_a_type"]
    type_b = rule["finding_b_type"]

    group_a = [f for f in findings if _normalize_type(f.finding_type) == type_a]
    group_b = [f for f in findings if _normalize_type(f.finding_type) == type_b]

    pairs = []
    for a in group_a:
        for b in group_b:
            # Same finding shouldn't pair with itself
            if a is not b:
                pairs.append((a, b))
    return pairs


def suggest_chains(findings: List[Finding]) -> List[ChainSuggestion]:
    """
    Analyze a list of findings and suggest attack chains.
    
    Args:
        findings: List of Finding objects from various scanners.
        
    Returns:
        List of ChainSuggestion objects sorted by severity.
    """
    suggestions: List[ChainSuggestion] = []
    seen_chains: set = set()

    for rule in RULES:
        pairs = _match_findings_to_rule(rule, findings)
        for finding_a, finding_b in pairs:
            chain_id = _make_chain_id(rule, finding_a, finding_b)
            if chain_id in seen_chains:
                continue
            seen_chains.add(chain_id)

            suggestion = ChainSuggestion(
                chain_id=chain_id,
                chain_name=rule["chain_name"],
                chain_description=rule["chain_description"],
                combined_severity=rule["combined_severity"],
                estimated_bounty=rule["estimated_bounty"],
                finding_a=finding_a,
                finding_b=finding_b,
                rule_name=rule["chain_name"],
                exploitation_steps=rule["exploitation_steps"],
                prerequisites=rule.get("prerequisites", []),
                impact=rule.get("impact", ""),
                remediation=rule.get("remediation", ""),
                confidence=rule.get("confidence", "medium"),
            )
            suggestions.append(suggestion)

    # Sort by severity (P1 first)
    severity_order = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}
    suggestions.sort(key=lambda s: severity_order.get(s.combined_severity, 5))

    return suggestions


def suggest_chains_from_dicts(finding_dicts: List[Dict[str, Any]]) -> List[ChainSuggestion]:
    """Convenience: accept raw dicts and convert to Finding objects."""
    findings = []
    for fd in finding_dicts:
        findings.append(Finding(
            finding_type=fd.get("finding_type", fd.get("type", "")),
            url=fd.get("url", ""),
            parameter=fd.get("parameter", fd.get("param", "")),
            severity=fd.get("severity", "P3"),
            details=fd.get("details", fd.get("description", "")),
            scanner=fd.get("scanner", ""),
            raw=fd,
        ))
    return suggest_chains(findings)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def generate_chain_report(suggestions: List[ChainSuggestion]) -> str:
    """Generate a human-readable chain analysis report."""
    if not suggestions:
        return "No attack chains identified from the provided findings."

    lines = [
        "=" * 70,
        "ATTACK CHAIN ANALYSIS REPORT",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Total chains identified: {len(suggestions)}",
        "=" * 70,
        "",
    ]

    severity_counts = {}
    for s in suggestions:
        severity_counts[s.combined_severity] = severity_counts.get(s.combined_severity, 0) + 1

    lines.append("SEVERITY SUMMARY:")
    for sev in ["P1", "P2", "P3", "P4", "P5"]:
        if sev in severity_counts:
            lines.append(f"  {sev}: {severity_counts[sev]} chain(s)")
    lines.append("")

    for i, s in enumerate(suggestions, 1):
        lines.append("-" * 70)
        lines.append(f"Chain #{i}: {s.chain_name}")
        lines.append(f"  Severity: {s.combined_severity}  |  Bounty: {s.estimated_bounty}  |  Confidence: {s.confidence}")
        lines.append(f"  Description: {s.chain_description}")
        lines.append(f"  Impact: {s.impact}")
        lines.append(f"  Finding A: [{s.finding_a.finding_type}] {s.finding_a.url} ({s.finding_a.parameter})")
        lines.append(f"  Finding B: [{s.finding_b.finding_type}] {s.finding_b.url} ({s.finding_b.parameter})")
        if s.prerequisites:
            lines.append(f"  Prerequisites: {'; '.join(s.prerequisites)}")
        lines.append("  Exploitation Steps:")
        for j, step in enumerate(s.exploitation_steps, 1):
            lines.append(f"    {j}. {step}")
        lines.append(f"  Remediation: {s.remediation}")
        lines.append("")

    return "\n".join(lines)


def export_chains_json(suggestions: List[ChainSuggestion]) -> str:
    """Export chains as JSON."""
    return json.dumps([s.to_dict() for s in suggestions], indent=2, default=str)


# ---------------------------------------------------------------------------
# Rule stats
# ---------------------------------------------------------------------------

def get_rule_coverage() -> Dict[str, Any]:
    """Return metadata about the rule database."""
    types_a = set(r["finding_a_type"] for r in RULES)
    types_b = set(r["finding_b_type"] for r in RULES)
    all_types = types_a | types_b
    severities = {}
    for r in RULES:
        sev = r["combined_severity"]
        severities[sev] = severities.get(sev, 0) + 1

    return {
        "total_rules": len(RULES),
        "unique_finding_types": len(all_types),
        "finding_types": sorted(all_types),
        "severity_distribution": severities,
        "aliases_count": len(TYPE_ALIASES),
    }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

async def main():
    """Demo / self-test."""
    import httpx  # noqa: F401 -- listed as project dep

    print("Smart Chain Engine - Self Test")
    print(f"Loaded {len(RULES)} chain rules")
    print(f"Loaded {len(TYPE_ALIASES)} type aliases")
    print()

    # Simulated findings
    demo_findings = [
        Finding(finding_type="reflected_xss", url="https://example.com/search", parameter="q", severity="P3"),
        Finding(finding_type="missing_csp", url="https://example.com", severity="P4"),
        Finding(finding_type="ssrf", url="https://example.com/proxy", parameter="url", severity="P2"),
        Finding(finding_type="cloud_meta", url="https://example.com", details="AWS EC2 instance", severity="P3"),
        Finding(finding_type="idor", url="https://example.com/api/users/123/profile", parameter="user_id", severity="P2"),
        Finding(finding_type="email_change_endpoint", url="https://example.com/api/users/123/email", severity="P3"),
        Finding(finding_type="sqli", url="https://example.com/products", parameter="id", severity="P2"),
        Finding(finding_type="admin_credentials", url="https://example.com/admin", details="Found admin users table", severity="P3"),
        Finding(finding_type="jwt_alg_none", url="https://example.com/api/auth", severity="P2"),
        Finding(finding_type="role", url="https://example.com/api/auth", details="role claim in JWT", severity="P3"),
        Finding(finding_type="file_upload", url="https://example.com/upload", severity="P3"),
        Finding(finding_type="no_upload_validation", url="https://example.com/upload", severity="P3"),
        Finding(finding_type="race", url="https://example.com/checkout", severity="P3"),
        Finding(finding_type="payment", url="https://example.com/checkout", severity="P3"),
    ]

    chains = suggest_chains(demo_findings)
    print(generate_chain_report(chains))

    coverage = get_rule_coverage()
    print("\nRule Coverage:")
    print(f"  Total rules: {coverage['total_rules']}")
    print(f"  Unique finding types: {coverage['unique_finding_types']}")
    print(f"  Severity distribution: {coverage['severity_distribution']}")


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
