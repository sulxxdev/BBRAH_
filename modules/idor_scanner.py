"""
BBRAH IDOR Detection Engine — UUID + Sequential + Multi-User
==============================================================
Sources:
  - IDOR Hunter — automated endpoint testing for insecure object references
  - Vulnhawk — AI-powered SAST scanner for auth bypass & IDOR detection
  - Autorize — Multi-user session comparison + auto-replay

Pattern: Multi-session replay with user-context swapping.
"""

import re
import uuid
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from enum import Enum

import requests


# ═══════════════════════════════════════════════════════════════
# 1. IDOR TYPE DETECTION
# ═══════════════════════════════════════════════════════════════

class IDORType(Enum):
    SEQUENTIAL_INT = "sequential_integer"
    UUID_V4 = "uuid_v4"
    UUID_V1 = "uuid_v1"
    HASH_MD5 = "hash_md5"
    BASE64 = "base64_encoded"
    EMAIL = "email_address"
    USERNAME = "username"
    SLUG = "slug_based"
    CUSTOM = "custom"


class IDORDetector:
    """Detect the type of object identifier used by an endpoint."""

    @staticmethod
    def classify(value: str) -> IDORType:
        """Classify an ID value into its IDOR type."""
        # UUID v4: 550e8400-e29b-41d4-a716-446655440000
        if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
                     value, re.IGNORECASE):
            return IDORType.UUID_V4
        # UUID v1/v2
        if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-5][0-9a-f]{3}-[0-9a-f]{3}-[0-9a-f]{12}$',
                     value, re.IGNORECASE):
            return IDORType.UUID_V1
        # Sequential integer
        if value.isdigit() and len(value) <= 10:
            return IDORType.SEQUENTIAL_INT
        # MD5 hash
        if re.match(r'^[0-9a-f]{32}$', value):
            return IDORType.HASH_MD5
        # Base64
        if re.match(r'^[A-Za-z0-9+/]{8,}={0,2}$', value):
            return IDORType.BASE64
        # Email
        if '@' in value and '.' in value.split('@')[1]:
            return IDORType.EMAIL
        # Slug
        if re.match(r'^[a-z0-9-]+$', value) and len(value) > 3:
            return IDORType.SLUG
        # Username
        if re.match(r'^[a-zA-Z][a-zA-Z0-9_]{2,20}$', value):
            return IDORType.USERNAME
        return IDORType.CUSTOM

    @staticmethod
    def generate_test_values(id_type: IDORType, original_value: str,
                              count: int = 10) -> List[str]:
        """Generate test ID values for the given IDOR type."""
        if id_type == IDORType.SEQUENTIAL_INT:
            base = int(original_value)
            return [str(base + i) for i in range(-5, count - 5)]
        elif id_type in (IDORType.UUID_V4, IDORType.UUID_V1):
            # Generate sibling UUIDs (same namespace, different values)
            return [str(uuid.uuid4()) for _ in range(count)]
        elif id_type == IDORType.HASH_MD5:
            import hashlib
            return [hashlib.md5(str(i).encode()).hexdigest() for i in range(count)]
        elif id_type == IDORType.BASE64:
            import base64
            return [base64.b64encode(str(i).encode()).decode() for i in range(count)]
        else:
            return [original_value]  # Can't generate for custom types


# ═══════════════════════════════════════════════════════════════
# 2. MULTI-USER IDOR SCANNER
# ═══════════════════════════════════════════════════════════════

@dataclass
class IDORFinding:
    """A detected IDOR vulnerability."""
    endpoint: str
    param_name: str
    original_id: str
    accessed_id: str
    id_type: IDORType
    user_a_status: int
    user_b_status: int
    response_diff: str = ""
    severity: str = "HIGH"


class MultiUserIDORScanner:
    """
    Multi-user IDOR scanner with session rotation.

    Tests every endpoint with:
      1. User A's credentials → capture baseline
      2. User B's credentials → capture baseline
      3. User A accessing User B's resources → detect IDOR

    Supports:
      - Sequential integer IDs (101, 102, 103...)
      - UUID v1/v4 (brute-force sibling UUIDs)
      - MD5/BASE64 encoded IDs
      - Email/username-based references
    """

    SENSITIVE_PATTERNS = [
        r'"email"\s*:\s*"[^@]+@[^"]+',
        r'"password"\s*:',
        r'"token"\s*:\s*"[^"]+',
        r'"ssn"\s*:\s*"\d{3}-\d{2}-\d{4}',
        r'"credit_card"\s*:',
        r'"api_key"\s*:\s*"[^"]+',
    ]

    def __init__(self):
        self._session_a = requests.Session()
        self._session_b = requests.Session()
        self.findings: List[IDORFinding] = []

    def set_session_a(self, cookies: Dict[str, str] = None,
                       headers: Dict[str, str] = None,
                       auth_token: str = None):
        """Configure User A's session."""
        if cookies:
            self._session_a.cookies.update(cookies)
        if headers:
            self._session_a.headers.update(headers)
        if auth_token:
            self._session_a.headers["Authorization"] = f"Bearer {auth_token}"

    def set_session_b(self, cookies: Dict[str, str] = None,
                       headers: Dict[str, str] = None,
                       auth_token: str = None):
        """Configure User B's session."""
        if cookies:
            self._session_b.cookies.update(cookies)
        if headers:
            self._session_b.headers.update(headers)
        if auth_token:
            self._session_b.headers["Authorization"] = f"Bearer {auth_token}"

    def scan_endpoint(self, url_template: str,  # e.g., "https://api.example.com/users/{id}/profile"
                       original_id_a: str,
                       original_id_b: str,
                       http_method: str = "GET",
                       body_template: Optional[str] = None,
                       id_placeholder: str = "{id}") -> Optional[IDORFinding]:
        """
        Scan a single endpoint for IDOR.

        Process:
          1. User A accesses their own resource → baseline
          2. User B accesses their own resource → baseline
          3. User A accesses User B's resource → IDOR test
          4. User B accesses User A's resource → reverse IDOR test
        """
        id_type = IDORDetector.classify(original_id_a)

        # Step 1: User A baseline
        url_a = url_template.replace(id_placeholder, original_id_a)
        resp_a_own = self._do_request(self._session_a, http_method, url_a, body_template)

        # Step 2: User B baseline
        url_b = url_template.replace(id_placeholder, original_id_b)
        resp_b_own = self._do_request(self._session_b, http_method, url_b, body_template)

        # Step 3: User A → User B resource (IDOR test)
        resp_a_to_b = self._do_request(self._session_a, http_method, url_b, body_template)

        # Check if User A accessed User B's data
        if self._is_idor(resp_a_own, resp_b_own, resp_a_to_b):
            finding = IDORFinding(
                endpoint=url_template,
                param_name=id_placeholder,
                original_id=original_id_a,
                accessed_id=original_id_b,
                id_type=id_type,
                user_a_status=resp_a_own.status_code if resp_a_own else 0,
                user_b_status=resp_b_own.status_code if resp_b_own else 0,
                response_diff=self._diff_details(resp_a_to_b),
            )
            self.findings.append(finding)
            return finding

        # Step 4: Reverse test — User B → User A
        resp_b_to_a = self._do_request(self._session_b, http_method, url_a, body_template)
        if self._is_idor(resp_b_own, resp_a_own, resp_b_to_a):
            finding = IDORFinding(
                endpoint=url_template,
                param_name=id_placeholder,
                original_id=original_id_b,
                accessed_id=original_id_a,
                id_type=id_type,
                user_a_status=resp_b_own.status_code if resp_b_own else 0,
                user_b_status=resp_a_own.status_code if resp_a_own else 0,
                response_diff=self._diff_details(resp_b_to_a),
            )
            self.findings.append(finding)
            return finding

        return None

    def brute_force_endpoint(self, url_template: str,
                              original_id: str, 
                              id_placeholder: str = "{id}",
                              range_size: int = 100,
                              http_method: str = "GET") -> List[IDORFinding]:
        """
        Brute-force sequential or UUID-based object references using User A session.
        """
        id_type = IDORDetector.classify(original_id)
        test_ids = IDORDetector.generate_test_values(id_type, original_id, range_size)
        findings = []

        base_url = url_template.replace(id_placeholder, original_id)
        base_resp = self._do_request(self._session_a, http_method, base_url)

        if not base_resp or base_resp.status_code != 200:
            return findings

        for test_id in test_ids:
            if test_id == original_id:
                continue
            test_url = url_template.replace(id_placeholder, test_id)
            resp = self._do_request(self._session_a, http_method, test_url)

            if resp and resp.status_code == 200:
                # Check if we got different (valid) data
                if resp.text != base_resp.text and len(resp.text) > 50:
                    finding = IDORFinding(
                        endpoint=url_template,
                        param_name=id_placeholder,
                        original_id=original_id,
                        accessed_id=test_id,
                        id_type=id_type,
                        user_a_status=base_resp.status_code,
                        user_b_status=resp.status_code,
                    )
                    findings.append(finding)
                    self.findings.append(finding)

        return findings

    def _do_request(self, session: requests.Session, method: str,
                     url: str, body_template: Optional[str] = None,
                     timeout: int = 10) -> Optional[requests.Response]:
        """Execute an HTTP request with error handling."""
        try:
            if method == "GET":
                return session.get(url, timeout=timeout, allow_redirects=False)
            elif method == "POST":
                return session.post(url, data=body_template, timeout=timeout,
                                     allow_redirects=False)
            elif method == "PUT":
                return session.put(url, data=body_template, timeout=timeout,
                                    allow_redirects=False)
            elif method == "DELETE":
                return session.delete(url, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            return None

    def _is_idor(self, resp_a_own, resp_b_own, resp_cross) -> bool:
        """Determine if a cross-user access constitutes IDOR."""
        if not resp_cross or not resp_b_own:
            return False
        # Same status and content as User B's own view
        if resp_cross.status_code == 200 and resp_b_own.status_code == 200:
            if len(resp_cross.text) > 100 and resp_cross.text == resp_b_own.text:
                return True
            # Check for sensitive data leakage
            for pattern in self.SENSITIVE_PATTERNS:
                if re.search(pattern, resp_cross.text, re.IGNORECASE):
                    return True
        return False

    def _diff_details(self, response) -> str:
        """Extract differentiating details from a response."""
        if not response:
            return ""
        text = response.text[:500]
        matches = []
        for pattern in self.SENSITIVE_PATTERNS:
            found = re.findall(pattern, text, re.IGNORECASE)
            matches.extend(found)
        return "; ".join(matches[:5])

    def generate_report(self) -> str:
        """Generate a Markdown report of all IDOR findings."""
        if not self.findings:
            return "# IDOR Scan Report\n\nNo vulnerabilities found."
            
        report = "# IDOR Scan Report\n\n"
        report += f"**Total Findings:** {len(self.findings)}\n\n"
        
        for i, f in enumerate(self.findings, 1):
            report += f"## Finding #{i}: {f.endpoint}\n"
            report += f"- **ID Type:** {f.id_type.value}\n"
            report += f"- **Original ID:** {f.original_id}\n"
            report += f"- **Accessed ID:** {f.accessed_id}\n"
            report += f"- **Response Diff:** {f.response_diff[:200] if f.response_diff else 'Data exposed'}\n"
            report += f"- **Severity:** {f.severity}\n"
            report += f"- **Status Codes:** User A={f.user_a_status}, User B={f.user_b_status}\n\n"
        return report
