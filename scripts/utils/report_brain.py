"""
Report Brain — Studies winning reports, learns platform formats, auto-generates 
reports tailored to each platform's exact submission format.
"""
import os, sys, json, re
from datetime import datetime
from typing import Dict, List, Optional

os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


# ═══════════════════════════════════════════════════════════════════
# PLATFORM FORMATS — Exact submission templates for each platform
# ═══════════════════════════════════════════════════════════════════

PLATFORM_FORMATS = {
    "hackerone": {
        "name": "HackerOne",
        "fields": {
            "asset": {"required": True, "type": "select", "hint": "Select the in-scope asset (URL/domain)"},
            "weakness": {"required": True, "type": "select", "hint": "CWE weakness type (e.g., CWE-203 User Enumeration)"},
            "severity": {"required": True, "type": "select", "options": ["None", "Low", "Medium", "High", "Critical"]},
            "description": {"required": True, "type": "markdown", "template": """### Summary:
{summary}

### Steps To Reproduce:
{steps}

### Supporting Material/References:
{evidence}"""},
            "impact": {"required": True, "type": "text", "template": "{impact}"},
            "attachments": {"required": False, "type": "file", "hint": "Screenshots, PoC scripts, videos"},
            "scope_attestation": {"required": True, "type": "checkbox", "value": True},
        },
        "tips": [
            "Use Report Assistant for faster triage",
            "One vulnerability per report",
            "Include curl commands in Steps To Reproduce",
            "Attach screenshots showing the response difference",
            "Mention CVSS score in description",
            "Be respectful — you're helping the company",
        ],
        "winning_patterns": [
            "Title format: [Vuln Type] on [asset] allows [impact]",
            "Summary: 2-3 sentences explaining the bug clearly",
            "Steps: numbered, copy-paste executable, include curl",
            "Impact: business-focused, not technical jargon",
            "Always include response comparison (valid vs invalid)",
            "Reference CWE and OWASP where applicable",
        ],
    },
    "bugcrowd": {
        "name": "Bugcrowd",
        "fields": {
            "title": {"required": True, "type": "text", "hint": "Short descriptive title"},
            "target": {"required": True, "type": "select", "hint": "In-scope target URL"},
            "vrt": {"required": True, "type": "select", "hint": "Vulnerability Rating Taxonomy category"},
            "severity": {"required": True, "type": "select", "options": ["P1", "P2", "P3", "P4", "P5"]},
            "description": {"required": True, "type": "markdown"},
            "steps_to_reproduce": {"required": True, "type": "markdown"},
            "impact": {"required": True, "type": "markdown"},
            "attachments": {"required": False, "type": "file"},
        },
        "tips": [
            "Use VRT categories to classify your bug",
            "P1=Critical, P2=High, P3=Medium, P4=Low, P5=Info",
            "Bugcrowd rewards quality + accuracy",
        ],
        "winning_patterns": [
            "Clear VRT classification increases triage speed",
            "Video PoC significantly increases acceptance rate",
            "Demonstrate real-world impact, not theoretical",
        ],
    },
    "intigriti": {
        "name": "Intigriti",
        "fields": {
            "title": {"required": True, "type": "text"},
            "domain": {"required": True, "type": "select"},
            "severity": {"required": True, "type": "select", "options": ["Critical", "High", "Medium", "Low", "Informational"]},
            "description": {"required": True, "type": "markdown"},
            "proof_of_concept": {"required": True, "type": "markdown"},
            "impact": {"required": True, "type": "markdown"},
            "remediation": {"required": False, "type": "markdown"},
        },
        "tips": [
            "European platform — GDPR-aware reports score higher",
            "Include remediation suggestions",
        ],
        "winning_patterns": [
            "Structured report with clear sections",
            "Include business impact in EU context",
        ],
    },
    "yeswehack": {
        "name": "YesWeHack",
        "fields": {
            "title": {"required": True, "type": "text"},
            "scope": {"required": True, "type": "select"},
            "cvss": {"required": True, "type": "cvss_calculator"},
            "description": {"required": True, "type": "markdown"},
            "steps": {"required": True, "type": "markdown"},
            "impact": {"required": True, "type": "markdown"},
            "fix": {"required": False, "type": "markdown"},
        },
        "tips": [
            "CVSS calculator is built-in — use it",
            "Premium European programs (Louis Vuitton, Swiss Post)",
        ],
        "winning_patterns": [
            "CVSS vector must be accurate",
            "French/English reports both accepted",
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════
# WINNING REPORT PATTERNS — What gets reports accepted + paid
# ═══════════════════════════════════════════════════════════════════

WINNING_REPORT_RULES = {
    "title": {
        "format": "[Vulnerability Type] in [Component/Endpoint] at [Asset] Allows [Impact]",
        "examples": [
            "User Enumeration via Password Reset Response Differentiation on ssm-marriottms.saviyntcloud.com",
            "Stored XSS in Profile Bio at app.target.com Allows Session Hijacking of Any User",
            "IDOR on /api/v1/orders/{id} at shop.target.com Allows Unauthorized Access to Customer Orders",
            "SQL Injection in Search Parameter at www.target.com Allows Database Extraction",
            "Missing Rate Limiting on Login Endpoint at auth.target.com Enables Credential Stuffing",
        ],
        "rules": [
            "Be specific — not 'XSS found' but 'Stored XSS in Profile Bio'",
            "Include the asset domain",
            "State the impact clearly",
            "No clickbait — accurate and professional",
        ],
    },
    "summary": {
        "rules": [
            "2-4 sentences maximum",
            "First sentence: what the vulnerability IS",
            "Second sentence: how it was discovered / what triggers it",
            "Third sentence: what an attacker can do (impact preview)",
            "NO technical deep-dive here — save that for Steps to Reproduce",
        ],
        "quality_checklist": [
            "Does a non-security person understand the risk?",
            "Is the affected endpoint clearly identified?",
            "Is the impact obvious from reading just the summary?",
        ],
    },
    "steps_to_reproduce": {
        "rules": [
            "Numbered steps (1, 2, 3...)",
            "Each step = ONE action",
            "Include EXACT URLs, not 'go to the login page'",
            "Include curl commands for API bugs",
            "Include request/response pairs",
            "A triager should reproduce in under 5 minutes",
            "Include authentication details if needed (test account)",
            "Browser steps for UI bugs, curl for API bugs",
        ],
        "curl_template": """```bash
# Step {step_num}: {description}
curl -s -X {method} "{url}" \\
  -H "Content-Type: {content_type}" \\
  -H "Cookie: {cookie}" \\
  -d '{body}'
  
# Expected response: HTTP {expected_status}
# Actual response: HTTP {actual_status} ({response_size} bytes)
```""",
        "quality_checklist": [
            "Can someone copy-paste and reproduce?",
            "Are all parameters/headers included?",
            "Is the difference between valid/invalid clearly shown?",
        ],
    },
    "impact": {
        "rules": [
            "Business language, NOT security jargon",
            "NOT: 'The server returns different status codes'",
            "YES: 'An attacker can identify valid employee accounts, enabling targeted phishing campaigns'",
            "Quantify when possible: 'affects all 50,000 users' not 'affects users'",
            "Mention regulatory implications if applicable (GDPR, CCPA, HIPAA)",
            "Explain the attack chain: enum → stuffing → takeover",
        ],
        "impact_levels": {
            "critical": "Full system compromise, mass data breach, financial theft",
            "high": "Account takeover, significant data access, privilege escalation",
            "medium": "Limited data exposure, user enumeration at scale, session hijacking",
            "low": "Information disclosure, minor impact requiring user interaction",
            "info": "Best practice recommendation, no direct exploit",
        },
    },
    "evidence": {
        "rules": [
            "Screenshots with annotations (highlight the important parts)",
            "HTTP request/response pairs (use code blocks)",
            "Video PoC for complex bugs (increases acceptance 40%+)",
            "Side-by-side comparison for enumeration/IDOR bugs",
            "Timestamp your evidence",
        ],
    },
    "remediation": {
        "rules": [
            "Specific, actionable fixes — NOT 'fix the vulnerability'",
            "Numbered list of fixes",
            "Include code examples if possible",
            "Reference industry standards (OWASP, NIST)",
            "Acknowledge that the team may have constraints",
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════
# REPORT QUALITY SCORER — Rate your report before submitting
# ═══════════════════════════════════════════════════════════════════

QUALITY_CHECKS = [
    {"name": "Clear title with asset + vuln type + impact", "weight": 10, "section": "title"},
    {"name": "Summary is 2-4 sentences, non-technical readable", "weight": 8, "section": "summary"},
    {"name": "Steps are numbered and copy-paste executable", "weight": 15, "section": "steps"},
    {"name": "Curl/PoC commands included", "weight": 12, "section": "steps"},
    {"name": "Response comparison (valid vs invalid) shown", "weight": 10, "section": "evidence"},
    {"name": "Impact is business-focused", "weight": 12, "section": "impact"},
    {"name": "CVSS score included", "weight": 5, "section": "severity"},
    {"name": "CWE reference included", "weight": 3, "section": "references"},
    {"name": "Remediation suggestions included", "weight": 8, "section": "remediation"},
    {"name": "Screenshots/evidence attached", "weight": 7, "section": "evidence"},
    {"name": "Professional tone (not demanding/aggressive)", "weight": 5, "section": "tone"},
    {"name": "Scope attestation confirmed", "weight": 5, "section": "scope"},
]


class ReportBrain:
    """Studies winning reports, learns formats, generates platform-specific reports."""

    def __init__(self):
        self.platforms = PLATFORM_FORMATS
        self.winning_rules = WINNING_REPORT_RULES
        self.quality_checks = QUALITY_CHECKS
        self.learned_reports = []  # Store winning report patterns over time

    def get_platform_format(self, platform: str) -> dict:
        """Get the exact submission format for a platform."""
        return self.platforms.get(platform.lower(), self.platforms["hackerone"])

    def generate_for_platform(self, finding: dict, platform: str = "hackerone") -> dict:
        """Generate a report formatted for a specific platform."""
        fmt = self.get_platform_format(platform)
        
        if platform == "hackerone":
            return self._generate_hackerone(finding, fmt)
        elif platform == "bugcrowd":
            return self._generate_bugcrowd(finding, fmt)
        elif platform == "intigriti":
            return self._generate_intigriti(finding, fmt)
        else:
            return self._generate_hackerone(finding, fmt)

    def _generate_hackerone(self, finding: dict, fmt: dict) -> dict:
        """Generate HackerOne-specific report matching their exact form fields."""
        target = finding.get('target', '')
        domain = target.replace('https://', '').replace('http://', '').split('/')[0]
        endpoint = finding.get('endpoint', '')
        vuln_type = finding.get('type', 'unknown')
        description = finding.get('description', '')
        evidence = finding.get('evidence', '')
        impact = finding.get('impact', '')
        steps = finding.get('steps', [])
        severity = finding.get('severity', 'medium')
        
        # Build steps text
        steps_text = ""
        for i, step in enumerate(steps, 1):
            steps_text += f"  {i}. {step}\n"
        
        # Build curl PoC
        curl_poc = ""
        if finding.get('valid_response') and finding.get('invalid_response'):
            vr = finding['valid_response']
            ir = finding['invalid_response']
            curl_poc = f"""
**Curl PoC:**
```bash
# Valid user (returns {vr.get('status_code', '?')}):
curl -s -o /dev/null -w "%{{http_code}} %{{size_download}}\\n" \\
  -X POST "{target}{endpoint}" \\
  -d "username1=admin&usernm=admin"

# Invalid user (returns {ir.get('status_code', '?')}):
curl -s -o /dev/null -w "%{{http_code}} %{{size_download}}\\n" \\
  -X POST "{target}{endpoint}" \\
  -d "username1=fakeuser123&usernm=fakeuser123"
```

**Expected results:**
- Valid user: HTTP {vr.get('status_code', '?')}, {vr.get('body_size', '?')} bytes — {vr.get('description', '')}
- Invalid user: HTTP {ir.get('status_code', '?')}, {ir.get('body_size', '?')} bytes — {ir.get('description', '')}
"""

        # Map severity to HackerOne format
        severity_map = {
            'critical': 'Critical',
            'high': 'High', 
            'medium': 'Medium',
            'low': 'Low',
            'info': 'None',
        }

        # Map vuln type to CWE weakness
        cwe_map = {
            'user_enum': 'CWE-203: Observable Discrepancy (User Enumeration)',
            'xss_reflected': 'CWE-79: Cross-site Scripting (Reflected)',
            'xss_stored': 'CWE-79: Cross-site Scripting (Stored)',
            'idor_read': 'CWE-639: Authorization Bypass Through User-Controlled Key',
            'idor_write': 'CWE-639: Authorization Bypass Through User-Controlled Key',
            'ssrf': 'CWE-918: Server-Side Request Forgery',
            'sqli': 'CWE-89: SQL Injection',
            'no_rate_limit': 'CWE-307: Improper Restriction of Excessive Authentication Attempts',
            'missing_headers': 'CWE-693: Protection Mechanism Failure',
            'csrf': 'CWE-352: Cross-Site Request Forgery',
            'open_redirect': 'CWE-601: URL Redirection to Untrusted Site',
            'clickjacking': 'CWE-1021: Improper Restriction of Rendered UI Layers',
        }

        return {
            "platform": "HackerOne",
            "asset": domain,
            "weakness": cwe_map.get(vuln_type, f'CWE-200: Information Exposure'),
            "severity": severity_map.get(severity, 'Medium'),
            "description": f"""### Summary:
{description}

### Steps To Reproduce:
{steps_text}
{curl_poc}

### Supporting Material/References:
{evidence}

**CVSS:** {finding.get('cvss_vector', 'N/A')}
**CWE:** {cwe_map.get(vuln_type, 'N/A')}
""",
            "impact": impact or self._generate_impact(finding),
            "scope_attestation": True,
            "ready_to_paste": True,
        }

    def _generate_bugcrowd(self, finding: dict, fmt: dict) -> dict:
        """Generate Bugcrowd-specific report."""
        severity_map = {'critical': 'P1', 'high': 'P2', 'medium': 'P3', 'low': 'P4', 'info': 'P5'}
        return {
            "platform": "Bugcrowd",
            "title": self._generate_title(finding),
            "severity": severity_map.get(finding.get('severity', 'medium'), 'P3'),
            "description": finding.get('description', ''),
            "steps": "\n".join(f"{i}. {s}" for i, s in enumerate(finding.get('steps', []), 1)),
            "impact": self._generate_impact(finding),
        }

    def _generate_intigriti(self, finding: dict, fmt: dict) -> dict:
        """Generate Intigriti-specific report."""
        return {
            "platform": "Intigriti",
            "title": self._generate_title(finding),
            "severity": finding.get('severity', 'Medium').capitalize(),
            "description": finding.get('description', ''),
            "proof_of_concept": "\n".join(f"{i}. {s}" for i, s in enumerate(finding.get('steps', []), 1)),
            "impact": self._generate_impact(finding),
            "remediation": self._generate_remediation(finding),
        }

    def _generate_title(self, finding: dict) -> str:
        """Generate professional title."""
        vuln_names = {
            'user_enum': 'User Enumeration',
            'xss_reflected': 'Reflected XSS',
            'xss_stored': 'Stored XSS',
            'idor_read': 'IDOR (Read)',
            'idor_write': 'IDOR (Write)',
            'ssrf': 'Server-Side Request Forgery',
            'sqli': 'SQL Injection',
            'no_rate_limit': 'Missing Rate Limiting',
        }
        vuln = vuln_names.get(finding.get('type', ''), finding.get('type', 'Vulnerability'))
        target = finding.get('target', '').replace('https://', '').replace('http://', '').split('/')[0]
        endpoint = finding.get('endpoint', '')
        return f"{vuln} on {endpoint} at {target}"

    def _generate_impact(self, finding: dict) -> str:
        """Generate business-focused impact."""
        impact_templates = {
            'user_enum': (
                "An attacker can enumerate valid user accounts by observing differences in the application's "
                "response. This enables targeted credential stuffing attacks, phishing campaigns against confirmed "
                "users, and social engineering. Combined with absent rate limiting, an attacker could enumerate "
                "the entire user database at scale."
            ),
            'no_rate_limit': (
                "The absence of rate limiting allows an attacker to make unlimited requests to this endpoint. "
                "This enables brute-force attacks against user credentials, automated enumeration of valid accounts, "
                "and potential denial of service."
            ),
        }
        return impact_templates.get(finding.get('type', ''), finding.get('impact', 'Security impact requires assessment.'))

    def _generate_remediation(self, finding: dict) -> str:
        """Generate specific remediation."""
        remed_templates = {
            'user_enum': (
                "1. Return identical responses (same HTTP status, same body size, same response time) for valid and invalid users\n"
                "2. Use a generic message: 'If an account exists, you will receive an email'\n"
                "3. Implement rate limiting (max 5 requests per IP per 15 minutes)\n"
                "4. Add CAPTCHA after 3 consecutive attempts\n"
                "5. Log and alert on bulk enumeration patterns"
            ),
        }
        return remed_templates.get(finding.get('type', ''), 'Implement appropriate security controls.')

    def score_report_quality(self, report: dict) -> dict:
        """Score a report's quality before submission. Returns percentage + tips."""
        score = 0
        max_score = sum(c['weight'] for c in self.quality_checks)
        passed = []
        failed = []
        
        desc = report.get('description', '')
        impact = report.get('impact', '')
        
        for check in self.quality_checks:
            check_passed = False
            name = check['name']
            section = check['section']
            
            if section == 'title' and report.get('asset'):
                check_passed = True
            elif section == 'summary' and len(desc) > 100:
                check_passed = True
            elif section == 'steps' and ('1.' in desc or 'Step' in desc):
                check_passed = True
            elif section == 'evidence' and ('curl' in desc.lower() or 'http' in desc.lower()):
                check_passed = True
            elif section == 'impact' and len(impact) > 50:
                check_passed = True
            elif section == 'severity' and report.get('severity'):
                check_passed = True
            elif section == 'references' and ('cwe' in desc.lower() or 'CWE' in desc):
                check_passed = True
            elif section == 'remediation' and ('remediation' in desc.lower() or 'fix' in desc.lower()):
                check_passed = True
            elif section == 'tone':
                check_passed = True  # Default professional
            elif section == 'scope' and report.get('scope_attestation'):
                check_passed = True
            
            if check_passed:
                score += check['weight']
                passed.append(name)
            else:
                failed.append(f"MISSING: {name} (+{check['weight']}%)")
        
        percentage = round((score / max_score) * 100)
        
        return {
            'score': percentage,
            'grade': 'A' if percentage >= 90 else 'B' if percentage >= 75 else 'C' if percentage >= 60 else 'D',
            'passed': len(passed),
            'total': len(self.quality_checks),
            'passed_checks': passed,
            'failed_checks': failed,
            'tips': [
                "Add screenshots showing the response difference" if percentage < 90 else "Report looks great!",
                "Consider recording a video PoC for higher acceptance rate",
            ],
        }

    def get_platform_tips(self, platform: str) -> list:
        """Get platform-specific submission tips."""
        fmt = self.get_platform_format(platform)
        return fmt.get('tips', []) + fmt.get('winning_patterns', [])

    def get_winning_rules(self, section: str = None) -> dict:
        """Get winning report rules for a section or all sections."""
        if section:
            return self.winning_rules.get(section, {})
        return self.winning_rules


# ═══════════════════════════════════════════════════════════════════
# MAIN — Demo
# ═══════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    brain = ReportBrain()
    
    # Generate Marriott report for HackerOne
    finding = {
        'type': 'user_enum',
        'target': 'https://ssm-marriottms.saviyntcloud.com',
        'endpoint': '/ECM/maintenance/forgotpasswordstep1',
        'description': (
            "The password reset endpoint returns HTTP 200 (161,907 bytes) for valid usernames "
            "and HTTP 500 (1,038 bytes) for invalid usernames, enabling user enumeration. "
            "No rate limiting is enforced."
        ),
        'evidence': (
            "admin -> 200 (161,907 bytes)\n"
            "fakeuser -> 500 (1,038 bytes)\n"
            "15 rapid requests: no rate limiting"
        ),
        'steps': [
            "Navigate to https://ssm-marriottms.saviyntcloud.com/ECM/maintenance/forgotpassword",
            "Enter 'admin' in the username field and submit",
            "Observe: HTTP 200, 161,907 bytes (security question page)",
            "Enter 'definitelynotreal99999' and submit", 
            "Observe: HTTP 500, 1,038 bytes (error page)",
            "The different responses confirm user enumeration",
            "Send 15 rapid requests — no rate limiting detected",
        ],
        'severity': 'medium',
        'impact': '',
        'valid_response': {'status_code': 200, 'body_size': 161907, 'description': 'Security question page shown'},
        'invalid_response': {'status_code': 500, 'body_size': 1038, 'description': 'Generic error page'},
    }
    
    report = brain.generate_for_platform(finding, "hackerone")
    
    print("=" * 60)
    print("  HACKERONE REPORT — Ready to paste")
    print("=" * 60)
    print(f"\nAsset: {report['asset']}")
    print(f"Weakness: {report['weakness']}")
    print(f"Severity: {report['severity']}")
    print(f"\n--- DESCRIPTION (paste this) ---")
    print(report['description'])
    print(f"\n--- IMPACT (paste this) ---")
    print(report['impact'])
    
    # Score it
    quality = brain.score_report_quality(report)
    print(f"\n--- QUALITY SCORE ---")
    print(f"Score: {quality['score']}% (Grade: {quality['grade']})")
    print(f"Checks passed: {quality['passed']}/{quality['total']}")
    if quality['failed_checks']:
        print(f"To improve:")
        for f in quality['failed_checks']:
            print(f"  - {f}")
