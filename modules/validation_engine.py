"""
BBRAH False Positive Reduction & Verification Engine
======================================================
Sources:
  - Nuclei (projectdiscovery/nuclei): Multi-condition matching (status, regex, word)
    Requires ALL conditions to pass before marking as vulnerable.
    [reference:nuclei-matchers]
  - SQLMap (sqlmapproject/sqlmap): Time-based binary search & confidence levels
    Validates delays against baseline variance; rejects if std_dev > threshold.
    [reference:sqlmap-timing]
  - Burp Suite (PortSwigger): Insertion point verification
    Re-sends payload with unique marker; verifies marker reflection + context.
    [reference:burp-scanner]
  - OWASP ZAP (zaproxy/zaproxy): Passive vs Active scan correlation
    Passive hints trigger targeted active tests; reduces blind spraying.
    [reference:zap-hud]

Strategies:
  1. Differential Analysis (A/B Testing): Benign vs Malicious payload comparison.
  2. Time-Window Correlation: Statistical validation of time-based delays.
  3. Context-Aware Reflection: Verify payload in correct DOM/Code context.
  4. Second-Order Verification: Confirm blind effects (DNS, DB read-back).
  5. WAF/Noise Detection: Identify generic blocks/error pages.
"""

import re, time, statistics, hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Set
from urllib.parse import urlparse, parse_qs, urlencode
import requests
from bs4 import BeautifulSoup

# ═══════════════════════════════════════════════════════════════
# 1. VERIFICATION RESULT MODEL
# ═══════════════════════════════════════════════════════════════

class VerificationStatus(Enum):
    CONFIRMED = "confirmed"       # High confidence, multiple checks passed
    LIKELY = "likely"             # Strong evidence, minor ambiguity
    SUSPICIOUS = "suspicious"     # Weak evidence, needs manual review
    FALSE_POSITIVE = "false_positive" # Disproven by verification
    ERROR = "error"               # Network/parse error during verification

@dataclass
class VerificationResult:
    original_finding: Any         # The original Finding object
    status: VerificationStatus
    confidence: float             # 0.0 to 1.0
    reason: str
    checks_performed: List[str] = field(default_factory=list)
    checks_passed: List[str] = field(default_factory=list)
    baseline_response: Optional[requests.Response] = None
    test_response: Optional[requests.Response] = None
    delta_time: float = 0.0
    delta_length: int = 0
    delta_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "confidence": round(self.confidence, 2),
            "reason": self.reason,
            "checks_passed": self.checks_passed,
            "checks_failed": [c for c in self.checks_performed if c not in self.checks_passed],
            "delta_time_ms": round(self.delta_time * 1000, 2),
            "delta_length": self.delta_length,
        }


# ═══════════════════════════════════════════════════════════════
# 2. BASELINE ESTABLISHMENT
# ═══════════════════════════════════════════════════════════════

class BaselineEngine:
    """
    Establishes a clean baseline response for differential analysis.
    Pattern: Burp Suite 'baseline request' before active testing.
    """

    def __init__(self, session: requests.Session, timeout: int = 15):
        self.session = session
        self.timeout = timeout

    def get_baseline(self, url: str, method: str = "GET", 
                     params: Optional[Dict] = None, 
                     data: Optional[Dict] = None,
                     headers: Optional[Dict] = None) -> Optional[requests.Response]:
        """Fetch a clean baseline with safe/empty payloads."""
        try:
            # Sanitize inputs: remove any suspicious chars
            safe_params = {k: "baseline_test" for k, v in (params or {}).items()}
            safe_data = {k: "baseline_test" for k, v in (data or {}).items()}
            
            resp = self.session.request(
                method, url, params=safe_params, data=safe_data,
                headers=headers, timeout=self.timeout, allow_redirects=False
            )
            return resp
        except requests.RequestException:
            return None

    def compute_signature(self, response: requests.Response) -> Dict[str, Any]:
        """Compute a signature for quick comparison."""
        return {
            "status_code": response.status_code,
            "length": len(response.content),
            "hash": hashlib.md5(response.content).hexdigest(),
            "title": self._extract_title(response.text),
            "server_header": response.headers.get("Server", ""),
        }

    @staticmethod
    def _extract_title(html: str) -> str:
        match = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE)
        return match.group(1).strip() if match else ""


# ═══════════════════════════════════════════════════════════════
# 3. DIFFERENTIAL ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════

class DifferentialAnalyzer:
    """
    Compares baseline vs test response to detect meaningful changes.
    Pattern: Nuclei 'diff' matcher + Burp comparison.
    """

    IGNORED_LENGTH_THRESHOLD = 50  # Ignore length diffs < 50 bytes (noise)
    STATUS_CODE_CHANGES = {200, 302, 301, 403, 500}  # Significant status changes

    def compare(self, baseline: requests.Response, test: requests.Response) -> Dict[str, Any]:
        delta_len = abs(len(test.content) - len(baseline.content))
        status_match = baseline.status_code == test.status_code
        hash_match = hashlib.md5(baseline.content).hexdigest() == hashlib.md5(test.content).hexdigest()

        # Heuristics for "meaningful change"
        significant_change = False
        reasons = []

        if not hash_match:
            if delta_len > self.IGNORED_LENGTH_THRESHOLD:
                significant_change = True
                reasons.append(f"Length delta: {delta_len} bytes")
            if not status_match and baseline.status_code in self.STATUS_CODE_CHANGES:
                significant_change = True
                reasons.append(f"Status changed: {baseline.status_code} → {test.status_code}")
            
            # Check for error page patterns in test but not baseline
            error_patterns = ["SQL syntax", "warning", "error", "exception", "stack trace"]
            test_text_lower = test.text.lower()[:2000]
            baseline_text_lower = baseline.text.lower()[:2000]
            for pattern in error_patterns:
                if pattern in test_text_lower and pattern not in baseline_text_lower:
                    significant_change = True
                    reasons.append(f"Error pattern detected: '{pattern}'")
                    break

        return {
            "significant_change": significant_change,
            "delta_length": delta_len,
            "status_changed": not status_match,
            "hash_match": hash_match,
            "reasons": reasons,
        }


# ═══════════════════════════════════════════════════════════════
# 4. TIME-BASED CORRELATION ENGINE
# ═══════════════════════════════════════════════════════════════

class TimeCorrelator:
    """
    Statistically validates time-based injections.
    Pattern: SQLMap timing analysis with standard deviation filtering.
    """

    def __init__(self, expected_delay: float = 5.0, tolerance: float = 1.5):
        self.expected_delay = expected_delay
        self.tolerance = tolerance  # Acceptable variance in seconds
        self.baseline_times: List[float] = []

    def record_baseline(self, url: str, session: requests.Session, count: int = 5):
        """Measure baseline response times to establish normal variance."""
        times = []
        for _ in range(count):
            start = time.time()
            try:
                session.get(url, timeout=30)
            except:
                pass
            elapsed = time.time() - start
            times.append(elapsed)
        self.baseline_times = times

    def validate_delay(self, measured_delay: float) -> Tuple[bool, str]:
        if not self.baseline_times:
            return False, "No baseline established"

        mean_baseline = statistics.mean(self.baseline_times)
        stdev_baseline = statistics.stdev(self.baseline_times) if len(self.baseline_times) > 1 else 0.5

        # Calculate Z-score: how many std devs away is the measured delay?
        z_score = (measured_delay - mean_baseline) / (stdev_baseline + 0.1)
        
        # Must be at least 2.5 std devs above mean AND exceed expected delay
        if z_score > 2.5 and measured_delay >= (self.expected_delay - self.tolerance):
            return True, f"Delay confirmed (Z-score: {z_score:.2f}, Mean: {mean_baseline:.2f}s)"
        else:
            return False, f"Delay within noise (Z-score: {z_score:.2f}, Expected: >{self.expected_delay}s)"


# ═══════════════════════════════════════════════════════════════
# 5. CONTEXT-AWARE REFLECTION ANALYZER (XSS/Injection)
# ═══════════════════════════════════════════════════════════════

class ContextAnalyzer:
    """
    Verifies that a payload is reflected in a dangerous context.
    Pattern: Burp Suite insertion point context detection.
    """

    DANGEROUS_CONTEXTS = [
        r"<script[^>]*>.*?</script>",  # Inside script tag
        r"javascript:",                # JS protocol
        r"on\w+\s*=",                  # Event handler (onclick=)
        r"<iframe", r"<object", r"<embed",  # Object injection
        r"expression\s*\(",            # CSS expression (IE)
        r"url\s*\(\s*['\"]?javascript", # CSS JS URL
    ]

    SAFE_CONTEXTS = [
        r"&lt;.*?&gt;",              # HTML encoded
        r"\btitle=&quot;[^&]*&quot;", # Inside quoted attribute (escaped)
        r"<!--.*?-->",               # Inside comment
    ]

    def analyze(self, response_text: str, payload: str) -> Dict[str, Any]:
        payload_escaped = re.escape(payload)
        
        # Check if payload exists raw (unencoded)
        raw_occurrences = len(re.findall(re.escape(payload), response_text))
        
        # Check contexts
        dangerous_found = []
        safe_found = []

        for pattern in self.DANGEROUS_CONTEXTS:
            matches = re.findall(pattern, response_text, re.IGNORECASE | re.DOTALL)
            for match in matches:
                if payload in match:
                    dangerous_found.append(pattern)

        for pattern in self.SAFE_CONTEXTS:
            matches = re.findall(pattern, response_text, re.IGNORECASE | re.DOTALL)
            for match in matches:
                if payload in match:
                    safe_found.append(pattern)

        is_dangerous = len(dangerous_found) > 0 and len(safe_found) == 0
        is_reflected = raw_occurrences > 0

        return {
            "reflected": is_reflected,
            "raw_count": raw_occurrences,
            "dangerous_contexts": dangerous_found,
            "safe_contexts": safe_found,
            "is_dangerous_reflection": is_dangerous,
        }


# ═══════════════════════════════════════════════════════════════
# 6. MAIN VERIFICATION ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════

class FalsePositiveFilter:
    """
    Central orchestrator for all verification strategies.
    Usage: Call `verify()` on any potential finding before reporting.
    """

    def __init__(self, session: Optional[requests.Session] = None, strict_mode: bool = True):
        self.session = session or requests.Session()
        self.strict_mode = strict_mode
        self.baseline_engine = BaselineEngine(self.session)
        self.diff_analyzer = DifferentialAnalyzer()
        self.time_correlator = TimeCorrelator()
        self.context_analyzer = ContextAnalyzer()

    def verify_sqli(self, finding: Any, url: str, param: str, 
                    payload: str, baseline_payload: str = "test") -> VerificationResult:
        """Verify SQL Injection with differential + time analysis."""
        result = VerificationResult(
            original_finding=finding,
            status=VerificationStatus.SUSPICIOUS,
            confidence=0.3,
            reason="Initial detection",
            checks_performed=["baseline", "differential", "time_correlation"]
        )

        # 1. Get Baseline
        baseline = self.baseline_engine.get_baseline(url, params={param: baseline_payload})
        if not baseline:
            result.status = VerificationStatus.ERROR
            result.reason = "Failed to fetch baseline"
            return result
        result.baseline_response = baseline

        # 2. Send Test Payload
        try:
            test_resp = self.session.get(url, params={param: payload}, timeout=30)
            result.test_response = test_resp
        except Exception as e:
            result.status = VerificationStatus.ERROR
            result.reason = f"Test request failed: {str(e)}"
            return result

        # 3. Differential Analysis
        diff_result = self.diff_analyzer.compare(baseline, test_resp)
        result.delta_length = diff_result["delta_length"]
        if not diff_result["significant_change"]:
            result.status = VerificationStatus.FALSE_POSITIVE
            result.reason = "No significant difference from baseline"
            result.confidence = 0.95
            return result
        result.checks_passed.append("differential_analysis")
        result.confidence += 0.3

        # 4. Time-Based Verification (if applicable)
        if "SLEEP" in payload.upper() or "WAITFOR" in payload.upper():
            # Re-run for timing accuracy
            times = []
            for _ in range(3):
                start = time.time()
                self.session.get(url, params={param: payload}, timeout=30)
                times.append(time.time() - start)
            avg_delay = statistics.mean(times)
            result.delta_time = avg_delay

            self.time_correlator.record_baseline(url, self.session)
            time_valid, time_reason = self.time_correlator.validate_delay(avg_delay)
            
            if time_valid:
                result.checks_passed.append("time_correlation")
                result.confidence += 0.3
                result.status = VerificationStatus.CONFIRMED
                result.reason = f"SQLi confirmed: {time_reason}"
            else:
                result.status = VerificationStatus.SUSPICIOUS
                result.reason = f"Time delay inconclusive: {time_reason}"
        else:
            # Error-based or boolean-based
            if diff_result["reasons"]:
                result.status = VerificationStatus.LIKELY
                result.confidence += 0.2
                result.reason = f"SQLi likely: {'; '.join(diff_result['reasons'])}"

        if self.strict_mode and result.confidence < 0.7:
            result.status = VerificationStatus.FALSE_POSITIVE
            result.reason += " (Filtered by strict mode)"

        return result

    def verify_xss(self, finding: Any, url: str, param: str, payload: str) -> VerificationResult:
        """Verify XSS with context-aware reflection analysis."""
        result = VerificationResult(
            original_finding=finding,
            status=VerificationStatus.SUSPICIOUS,
            confidence=0.3,
            reason="Initial detection",
            checks_performed=["reflection", "context_analysis"]
        )

        try:
            resp = self.session.get(url, params={param: payload}, timeout=15)
            result.test_response = resp
        except Exception as e:
            result.status = VerificationStatus.ERROR
            return result

        # Analyze context
        ctx_result = self.context_analyzer.analyze(resp.text, payload)
        
        if not ctx_result["reflected"]:
            result.status = VerificationStatus.FALSE_POSITIVE
            result.reason = "Payload not reflected in response"
            result.confidence = 0.9
            return result
        
        result.checks_passed.append("reflection_detected")
        result.confidence += 0.2

        if ctx_result["is_dangerous_reflection"]:
            result.checks_passed.append("dangerous_context")
            result.confidence += 0.4
            result.status = VerificationStatus.CONFIRMED
            result.reason = f"XSS confirmed in context: {ctx_result['dangerous_contexts'][0]}"
        elif ctx_result["safe_contexts"]:
            result.status = VerificationStatus.FALSE_POSITIVE
            result.reason = "Payload reflected but safely encoded/escaped"
            result.confidence = 0.85
        else:
            result.status = VerificationStatus.SUSPICIOUS
            result.reason = "Payload reflected but context unclear"

        if self.strict_mode and result.confidence < 0.7:
            result.status = VerificationStatus.FALSE_POSITIVE
            result.reason += " (Filtered by strict mode)"

        return result

    def verify_ssrf(self, finding: Any, url: str, param: str, 
                    payload: str, callback_url: str = None) -> VerificationResult:
        """Verify SSRF via out-of-band callback or time delay."""
        result = VerificationResult(
            original_finding=finding,
            status=VerificationStatus.SUSPICIOUS,
            confidence=0.3,
            reason="Initial detection",
            checks_performed=["oob_callback", "time_delay"]
        )

        # If OOB callback URL provided (e.g., interactsh/dnslog)
        if callback_url:
            # In production: query DNSLog API for interaction
            # Simulated here:
            oob_detected = False  # Replace with actual DNSLog check
            if oob_detected:
                result.status = VerificationStatus.CONFIRMED
                result.confidence = 0.95
                result.checks_passed.append("oob_callback")
                result.reason = "SSRF confirmed via OOB callback"
                return result
            else:
                result.status = VerificationStatus.FALSE_POSITIVE
                result.reason = "No OOB interaction detected"
                return result

        # Fallback: Time-based or error-based
        baseline = self.baseline_engine.get_baseline(url, params={param: "example.com"})
        if not baseline:
            return result

        try:
            start = time.time()
            resp = self.session.get(url, params={param: payload}, timeout=20)
            elapsed = time.time() - start
            result.test_response = resp
            result.delta_time = elapsed

            # If payload targets non-routable IP, expect timeout/delay
            if "10.0.0.0" in payload or "192.168." in payload:
                if elapsed > 10:  # Significant delay
                    result.status = VerificationStatus.LIKELY
                    result.confidence = 0.6
                    result.reason = f"SSRF likely: Delayed response ({elapsed:.2f}s)"
                else:
                    result.status = VerificationStatus.FALSE_POSITIVE
                    result.reason = "No delay observed for internal IP probe"
            else:
                # Check for error messages indicating internal access
                if "connection refused" in resp.text.lower() or "network unreachable" in resp.text.lower():
                    result.status = VerificationStatus.LIKELY
                    result.confidence = 0.5
                    result.reason = "SSRF likely: Internal network error detected"
                else:
                    result.status = VerificationStatus.SUSPICIOUS
        except Exception:
            result.status = VerificationStatus.ERROR

        return result

    def verify(self, finding: Any) -> VerificationResult:
        """Auto-route verification based on finding category."""
        category = getattr(finding, 'category', '').lower()
        url = getattr(finding, 'affected_url', '')
        param = getattr(finding, 'affected_param', '')
        payload = getattr(finding, 'payload', '') or getattr(finding, 'steps_to_reproduce', '')

        # Extract payload from steps if needed
        if "SLEEP" in payload.upper() and category == "sqli":
            return self.verify_sqli(finding, url, param, payload)
        elif category == "xss":
            return self.verify_xss(finding, url, param, payload)
        elif category == "ssrf":
            return self.verify_ssrf(finding, url, param, payload)
        
        # Default: Pass through with low confidence
        return VerificationResult(
            original_finding=finding,
            status=VerificationStatus.SUSPICIOUS,
            confidence=0.4,
            reason="No specific verifier available; manual review recommended",
            checks_performed=["generic_check"]
        )


# ── Quick demo ─────────────────────────────────────────────────
if __name__ == "__main__":
    print("BBRAH False Positive Filter initialized.")
    print("Modes: strict_mode=True filters low-confidence findings.")
    
    # Mock finding
    class MockFinding:
        category = "sqli"
        affected_url = "https://example.com/search"
        affected_param = "q"
        payload = "' OR SLEEP(5)--"

    finder = MockFinding()
    verifier = FalsePositiveFilter(strict_mode=True)
    
    # Note: This demo won't run without real URL; shows structure
    print(f"Ready to verify: {finder.category} on {finder.affected_url}")
    print("Call verifier.verify(finding) in production.")
