"""
Bug Bounty Agent - Auto Submission Report Writer
Generates professional HackerOne/Bugcrowd-ready vulnerability reports.
"""

from datetime import datetime
from pathlib import Path


# CVSS v3.1 scoring (simplified)
CVSS_MAP = {
    "Reflected XSS": {"score": 6.1, "vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "base": "medium"},
    "Server-Side Template Injection": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "Expression Language Injection": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "SQL Injection (Error-based)": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "SQL Injection (Boolean-based)": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "Server-Side Request Forgery (SSRF)": {"score": 9.1, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "base": "critical"},
    "CORS Misconfiguration": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base": "high"},
    "Open Redirect": {"score": 4.7, "vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N", "base": "medium"},
    "Exposed Environment File": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "Exposed Git Repository": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base": "high"},
    "Sensitive Data Exposure": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base": "high"},
    "Broken Access Control": {"score": 8.6, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "base": "high"},
    "Potential IDOR": {"score": 6.5, "vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "base": "medium"},
    "Missing Rate Limiting": {"score": 5.3, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", "base": "medium"},
    "PHP Info Exposed": {"score": 5.3, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base": "medium"},
    "API Documentation Exposed": {"score": 3.7, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base": "low"},
    "Debug Endpoint Exposed": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base": "high"},
    "Spring Actuator Exposed": {"score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base": "high"},
    "WordPress User Enumeration": {"score": 5.3, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base": "medium"},
    "Database Backup Exposed": {"score": 9.8, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base": "critical"},
    "Debug/Error Information Disclosure": {"score": 5.3, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base": "medium"},
}


def get_cvss(vuln_type: str, chained: bool = False) -> dict:
    """Get CVSS score for a vulnerability type."""
    base = CVSS_MAP.get(vuln_type, {"score": 5.0, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base": "medium"})
    if chained and base["score"] < 9.0:
        # Chained findings get a bump
        return {**base, "score": min(base["score"] + 1.5, 10.0), "chained": True}
    return {**base, "chained": False}


def generate_submission(finding: dict, domain: str, program_name: str = "") -> str:
    """
    Generate a professional HackerOne/Bugcrowd submission report for a single finding.
    """
    chained = "CHAIN" in finding.get("evidence", "")
    cvss = get_cvss(finding["type"], chained)

    # Build the report
    report = f"""# {finding["type"]} on {domain}

## Summary

A **{finding["type"]}** vulnerability was identified on `{domain}`. This vulnerability allows an attacker to {_impact_description(finding["type"])}

**Severity:** {finding["severity"].upper()}
**CVSS v3.1 Score:** {cvss["score"]}/10.0 ({cvss["base"].upper()})
**CVSS Vector:** `{cvss["vector"]}`
{f"**Note:** Severity escalated due to finding chaining." if cvss["chained"] else ""}
{f"**Program:** {program_name}" if program_name else ""}

## Vulnerability Details

**Type:** {finding["type"]}
**Location:** `{finding["location"]}`

{finding["evidence"]}

## Steps to Reproduce

1. Navigate to the target URL:
   ```
   {finding["location"]}
   ```

2. {"Inject the following payload:" if finding.get("payload") else "Observe the response:"}
   ```
   {finding.get("payload", "N/A")}
   ```

3. Observe the result: {_observe_step(finding["type"])}

## Proof of Concept

**Request:**
```
GET {finding["location"]}{finding.get("payload", "")} HTTP/1.1
Host: {domain}
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
```

**Evidence:**
```
{finding["evidence"]}
```

## Impact

{_impact_section(finding["type"], domain)}

## Remediation

{finding.get("remediation", "Apply appropriate security controls.")}

## References

{_references(finding["type"])}

---
*Report generated on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} by Bug Hunt Agent*
*This is an automated report -- verify findings manually before submission.*
"""
    return report


def generate_all_submissions(results: dict, output_dir: str = "output") -> list[str]:
    """Generate submission reports for all findings."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    reports = []
    domain = results["domain"]

    # Only generate reports for medium+ findings
    reportable = [f for f in results.get("findings", []) if f["severity"] in ("critical", "high", "medium")]

    for i, finding in enumerate(reportable, 1):
        report = generate_submission(finding, domain)
        safe_domain = "".join(c if c.isalnum() else "_" for c in domain)
        safe_type = "".join(c if c.isalnum() else "_" for c in finding["type"])
        filename = f"submission_{safe_domain}_{safe_type}_{i}.md"
        path = out_dir / filename
        path.write_text(report, encoding="utf-8")
        reports.append(str(path))

    return reports


# ─────────────────────────────────────────
# Helper functions for report content
# ─────────────────────────────────────────

def _impact_description(vuln_type: str) -> str:
    impacts = {
        "Reflected XSS": "execute arbitrary JavaScript in the context of the victim's browser session, potentially stealing session cookies, performing actions on behalf of the user, or redirecting them to malicious sites.",
        "Server-Side Template Injection": "execute arbitrary code on the server, potentially leading to full server compromise, data exfiltration, and lateral movement.",
        "Expression Language Injection": "execute arbitrary expressions on the server, potentially leading to remote code execution and full system compromise.",
        "SQL Injection (Error-based)": "extract sensitive data from the database, modify or delete records, and potentially execute system commands on the database server.",
        "SQL Injection (Boolean-based)": "extract sensitive data from the database through boolean inference, including user credentials, personal information, and business data.",
        "Server-Side Request Forgery (SSRF)": "make requests from the server to internal resources, potentially accessing cloud metadata endpoints, internal APIs, and other services not exposed to the internet.",
        "CORS Misconfiguration": "read authenticated data cross-origin from any website, effectively bypassing the same-origin policy and stealing sensitive user information.",
        "Open Redirect": "redirect users to malicious websites, enabling phishing attacks by abusing the trust users have in the legitimate domain.",
        "Exposed Environment File": "access sensitive configuration including database credentials, API keys, and secret tokens that could lead to full application compromise.",
        "Exposed Git Repository": "reconstruct the application's source code, revealing internal logic, hardcoded secrets, and additional attack surface.",
        "Sensitive Data Exposure": "access sensitive information including API keys, tokens, or credentials that were inadvertently exposed in client-side code.",
        "Broken Access Control": "access resources and data that should require authentication, potentially exposing other users' information.",
        "Potential IDOR": "access resources belonging to other users by manipulating object references, potentially exposing sensitive personal or financial data.",
        "Missing Rate Limiting": "perform brute-force attacks against authentication endpoints without being blocked, potentially compromising user accounts.",
        "Debug Endpoint Exposed": "access internal application state, memory contents, and runtime configuration that could reveal sensitive information.",
        "Spring Actuator Exposed": "access Spring Boot management endpoints that reveal environment variables, health information, and internal configuration.",
        "Database Backup Exposed": "download the full database backup containing all application data, user records, and potentially credentials.",
    }
    return impacts.get(vuln_type, "compromise the security of the application and its users.")


def _observe_step(vuln_type: str) -> str:
    steps = {
        "Reflected XSS": "The injected payload is reflected in the HTML response without proper sanitization, demonstrating that JavaScript execution is possible.",
        "SQL Injection (Error-based)": "The server returns a database error message, confirming that the input is being passed directly into SQL queries.",
        "SQL Injection (Boolean-based)": "The response differs between TRUE and FALSE conditions, indicating the parameter is vulnerable to boolean-based blind SQL injection.",
        "CORS Misconfiguration": "The server reflects the attacker-controlled Origin header in the Access-Control-Allow-Origin response header.",
        "Open Redirect": "The server issues a redirect to the attacker-controlled URL without validation.",
        "Missing Rate Limiting": "After 12 rapid requests with invalid credentials, no rate limiting or account lockout is triggered.",
    }
    return steps.get(vuln_type, "The vulnerability is confirmed by the server's response.")


def _impact_section(vuln_type: str, domain: str) -> str:
    sections = {
        "Reflected XSS": f"""An attacker can craft a malicious URL containing JavaScript payload and trick a user into clicking it (e.g., via phishing email or social media). When the victim visits the URL, the attacker's JavaScript executes in their browser with full access to their session on `{domain}`.

**Possible attacks:**
- Session hijacking (cookie theft)
- Keylogging on the page
- Phishing overlay (fake login form)
- Cryptocurrency mining
- Defacement""",
        "SQL Injection (Error-based)": f"""The SQL injection vulnerability on `{domain}` allows an attacker to:

- **Extract all data** from the database (users, passwords, financial records)
- **Modify or delete** database records
- **Bypass authentication** entirely
- **Potentially execute OS commands** via xp_cmdshell (MSSQL) or similar
- **Pivot to internal network** if the database server has additional access""",
        "Missing Rate Limiting": f"""The lack of rate limiting on authentication endpoints allows:

- **Credential stuffing** using leaked password databases
- **Brute force attacks** against user accounts
- **Account enumeration** by observing response differences
- **Denial of service** through excessive login attempts""",
    }
    return sections.get(vuln_type, f"This vulnerability poses a security risk to `{domain}` and its users. An attacker could exploit it to compromise user data or application integrity.")


def _references(vuln_type: str) -> str:
    refs = {
        "Reflected XSS": """- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Scripting_Prevention_Cheat_Sheet.html)
- [CWE-79: Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)
- [HackerOne XSS Reports](https://hackerone.com/hacktivity?querystring=XSS)""",
        "SQL Injection (Error-based)": """- [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [PortSwigger SQL Injection](https://portswigger.net/web-security/sql-injection)""",
        "SQL Injection (Boolean-based)": """- [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)""",
        "CORS Misconfiguration": """- [OWASP CORS Misconfiguration](https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny)
- [PortSwigger CORS](https://portswigger.net/web-security/cors)""",
        "Open Redirect": """- [CWE-601: Open Redirect](https://cwe.mitre.org/data/definitions/601.html)
- [OWASP Unvalidated Redirects](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)""",
        "Missing Rate Limiting": """- [OWASP Brute Force Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)""",
    }
    return refs.get(vuln_type, "- [OWASP Top 10](https://owasp.org/www-project-top-ten/)\n- [CWE Database](https://cwe.mitre.org/)")
