"""
BBRAH Phase 1-2: Universal Base Class for All Attack Modules
=============================================================
Enhanced with pwncat BaseModule patterns (BSD-3) and TASER abstractions.

Sources:
- pwncat BaseModule: https://github.com/calebstewart/pwncat (BSD-3)
  Integrated from docs/source/api/modules.rst L22-L49
- TASER abstraction library: https://github.com/m8r0wn/taser (BSD-3-Clause)

This base class provides:
- Unified interface for all attack modules (pwncat pattern)
- Argument descriptor system with type validation
- Severity enum (CRITICAL, HIGH, MEDIUM, LOW, INFO)
- Finding & ModuleResult dataclasses
- Built-in rate limiting with adaptive RPS
- WAF detection integration
- Pre/post-run hooks
- Automatic retry logic
- Response caching
- Session management
- Auth token injection
- Progress callbacks
- Result standardization
- Module discovery (recursive subclass enumeration)

Usage:
    class SQLiBypassModule(AttackModule):
        NAME = "sqli_bypass"
        DESCRIPTION = "Attempt SQL injection bypasses"
        CATEGORY = "bypass"
        ARGUMENTS = {
            "target": Argument(type=str, required=True, help="Target URL"),
            "max_requests": Argument(type=int, default=50),
        }
        
        def run(self, target, max_requests):
            # Your attack logic here
            return ModuleResult(
                module_name=self.NAME,
                findings=[Finding(title="SQLi found", severity=Severity.HIGH)]
            )
"""

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Callable, Iterator
from pathlib import Path
import json
import hashlib
from enum import Enum
import uuid

import httpx

logger = logging.getLogger("bbrah.module")


# ── Baseline Manager (NEW - False Positive Reduction) ─────────────────────────────
class BaselineManager:
    """
    Records clean request fingerprints for a given URL.
    Used to later decide if a response is truly anomalous.
    """
    def __init__(self):
        self.baselines: Dict[str, dict] = {}

    async def record_baseline(self, session: httpx.AsyncClient, url: str) -> dict:
        """Send a clean GET to `url` and store baseline metrics."""
        try:
            resp = await session.get(url, headers={"User-Agent": session.headers.get("User-Agent", "")})
            content = resp.text
            baseline = {
                "status": resp.status_code,
                "length": len(content),
                "time": resp.elapsed.total_seconds(),
                "body_sample": content[:200],         # first 200 chars
                "headers": dict(resp.headers),
            }
            self.baselines[url] = baseline
            return baseline
        except Exception:
            return {}

    def get_baseline(self, url: str) -> dict:
        return self.baselines.get(url, {})


# ── Nonce Payload Factory (NEW - False Positive Reduction) ────────────────────────
class NoncePayloadFactory:
    """
    Injects unique nonces into payloads to verify they originate from our requests.
    """
    @staticmethod
    def inject_nonce(payload: str, context: str = "html") -> tuple[str, str]:
        """
        Returns (modified_payload, nonce).
        The nonce is embedded in a way that doesn't break the payload.
        """
        nonce = uuid.uuid4().hex[:12]
        if context == "html":
            if "<script>" in payload:
                modified = payload.replace("alert(1)", f"alert(`{nonce}`)")
            else:
                modified = f"{payload}<!--{nonce}-->"
        elif context == "sql":
            modified = f"{payload} /*{nonce}*/"
        else:
            modified = f"{payload}{nonce}"
        return modified, nonce

    @staticmethod
    def verify_nonce(response_body: str, nonce: str) -> bool:
        """Check that the exact nonce string appears in the response."""
        return nonce in response_body


# ── Response Analyzer (NEW - False Positive Reduction) ─────────────────────────────
class ResponseAnalyzer:
    """
    Enforces strict Proof-of-Execution before reporting vulnerabilities.
    """
    SQL_ERROR_PATTERNS = [
        "you have an error in your sql syntax", "mysql_fetch", "ora-", "postgresql",
        "sqlite", "microsoft ole db", "unclosed quotation mark", "syntax error",
        "warning.*mysql", "valid mysql result", "mysql resultset", "mysql_numrows",
        "supplied argument is not a valid mysql", "invalid query", "sql syntax"
    ]
    TIME_THRESHOLD_MULTIPLIER = 5
    TIME_ABSOLUTE_MINIMUM = 4.0

    def check_reflected_xss(self, response_body: str, payload: str, nonce: str = None) -> tuple[bool, str]:
        """XSS confirmed ONLY if nonce (or raw payload) exists in HTML."""
        if nonce and nonce in response_body:
            base_payload = payload.split(f"<!--{nonce}-->")[0] if f"<!--{nonce}-->" in payload else payload
            if base_payload in response_body or nonce in response_body:
                return True, f"Reflected XSS with nonce {nonce}."
            return False, "Nonce reflected but base payload missing."
        if payload in response_body:
            return True, f"Reflected XSS: '{payload}' found in source."
        return False, "XSS payload not reflected."

    def check_error_based_sqli(self, response_body: str) -> tuple[bool, str]:
        """SQLi confirmed ONLY if SQL error keywords are present."""
        body_lower = response_body.lower()
        for pattern in self.SQL_ERROR_PATTERNS:
            if pattern in body_lower:
                return True, f"Error-based SQLi: DB error '{pattern}' detected."
        return False, "No SQL error indicators found."

    def check_time_based_sqli(self, response_time: float, baseline_time: float) -> tuple[bool, str]:
        """Confirmed ONLY if response time exceeds dynamic + absolute thresholds."""
        dynamic_threshold = baseline_time * self.TIME_THRESHOLD_MULTIPLIER
        effective_threshold = max(dynamic_threshold, self.TIME_ABSOLUTE_MINIMUM)
        if response_time > effective_threshold:
            return True, f"Time-based SQLi: {response_time:.2f}s >> threshold {effective_threshold:.2f}s."
        return False, f"No timing anomaly: {response_time:.2f}s within limit {effective_threshold:.2f}s."


# ── Argument descriptor (pwncat pattern) ──────────────────────────────────────────
@dataclass
class Argument:
    """Module argument descriptor — name, type, default, help."""
    type: type = str
    default: Any = None
    required: bool = False
    help: str = ""


# ── Result descriptors (pwncat pattern) ───────────────────────────────────────────
class Severity(Enum):
    """Severity levels for findings."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    """
    Single vulnerability or detection result.
    Pattern derived from pwncat Finding and Pentestly result objects.
    """
    title: str
    description: str
    severity: Severity = Severity.INFO
    evidence: Optional[Dict[str, Any]] = None
    waf_status: Optional[str] = None           # filled by rate-limiter/WAF detector
    reproducible: Optional[str] = None          # curl one-liner or request repr
    # Legacy compatibility fields
    url: Optional[str] = None
    parameter: Optional[str] = None
    payload: Optional[str] = None
    confidence: float = 0.0
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None


@dataclass
class ModuleResult:
    """
    Aggregated output from a module run.
    Pattern derived from pwncat ModuleResult.
    """
    module_name: str
    findings: List[Finding] = field(default_factory=list)
    raw_output: Optional[Any] = None
    success: bool = True
    error_message: Optional[str] = None


# ── Legacy AttackResult for backward compatibility ────────────────────────────────
@dataclass
class AttackResult:
    """Standardized result format for all attacks."""
    vulnerability_type: str
    severity: str  # "Critical", "High", "Medium", "Low", "Info"
    url: str
    parameter: Optional[str]
    payload: Optional[str]
    evidence: str  # What proves the vuln exists
    request: Optional[str] = None  # Full HTTP request
    response: Optional[str] = None  # Full HTTP response
    timestamp: float = field(default_factory=time.time)
    confidence: float = 0.0  # 0.0 to 1.0
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    remediation: Optional[str] = None
    extra_data: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON export."""
        return {
            "vulnerability_type": self.vulnerability_type,
            "severity": self.severity,
            "url": self.url,
            "parameter": self.parameter,
            "payload": self.payload,
            "evidence": self.evidence,
            "request": self.request,
            "response": self.response,
            "timestamp": self.timestamp,
            "confidence": self.confidence,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "remediation": self.remediation,
            "extra_data": self.extra_data
        }
    
    def to_json(self, indent: int = 2) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)


@dataclass
class AttackConfig:
    """Configuration for attack modules."""
    rps: float = 2.0  # Requests per second
    timeout: int = 30
    max_retries: int = 3
    follow_redirects: bool = False
    verify_ssl: bool = True
    user_agent: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    proxies: Optional[Dict[str, str]] = None
    rate_limit_enabled: bool = True
    waf_detection_enabled: bool = True
    cache_responses: bool = True
    progress_callback: Optional[Callable] = None
    

class AdaptiveRateLimiter:
    """
    Smart rate limiter that adjusts based on WAF responses.
    
    Features:
    - Starts at configured RPS
    - Drops to 0.1 RPS on 429/503 responses
    - Gradually increases RPS on success
    - Implements exponential backoff
    - Tracks success/failure ratios
    """
    
    def __init__(self, initial_rps: float = 2.0):
        self.initial_rps = initial_rps
        self.current_rps = initial_rps
        self.min_rps = 0.1
        self.max_rps = 10.0
        self.last_request_time = 0.0
        self.consecutive_failures = 0
        self.consecutive_successes = 0
        self.total_requests = 0
        self.failed_requests = 0
        
    async def acquire(self):
        """Wait until it's time to send the next request."""
        now = time.time()
        delay = 1.0 / self.current_rps
        elapsed = now - self.last_request_time
        
        if elapsed < delay:
            await asyncio.sleep(delay - elapsed)
        
        self.last_request_time = time.time()
    
    def record_success(self):
        """Record a successful request."""
        self.total_requests += 1
        self.consecutive_successes += 1
        self.consecutive_failures = 0
        
        # Gradually increase RPS after successes
        if self.consecutive_successes >= 5 and self.current_rps < self.max_rps:
            self.current_rps = min(self.current_rps * 1.2, self.max_rps)
            logger.debug(f"RPS increased to {self.current_rps:.2f}")
    
    def record_failure(self, status_code: Optional[int] = None):
        """Record a failed request."""
        self.total_requests += 1
        self.failed_requests += 1
        self.consecutive_failures += 1
        self.consecutive_successes = 0
        
        # Aggressively decrease RPS on rate limit errors
        if status_code in [429, 503, 502]:
            self.current_rps = max(self.current_rps * 0.3, self.min_rps)
            logger.warning(f"Rate limit detected, RPS dropped to {self.current_rps:.2f}")
        elif self.consecutive_failures >= 3:
            self.current_rps = max(self.current_rps * 0.5, self.min_rps)
            logger.debug(f"Multiple failures, RPS reduced to {self.current_rps:.2f}")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get current statistics."""
        return {
            "current_rps": self.current_rps,
            "initial_rps": self.initial_rps,
            "total_requests": self.total_requests,
            "failed_requests": self.failed_requests,
            "failure_rate": self.failed_requests / max(self.total_requests, 1),
            "consecutive_successes": self.consecutive_successes,
            "consecutive_failures": self.consecutive_failures
        }


class AttackModule(ABC):
    """
    Universal base class for all attack modules.
    
    Pattern derived from pwncat BaseModule (BSD-3), fsociety, and Pentestly.
    
    Provides:
    - Standardized interface with ARGUMENTS descriptor system
    - Built-in rate limiting
    - WAF detection hooks
    - Pre/post-run hooks
    - Retry logic
    - Response caching
    - Session management
    - Progress tracking
    - Module discovery (recursive subclass enumeration)
    
    Subclass and override:
      - ARGUMENTS (dict[str, Argument])
      - NAME, DESCRIPTION, CATEGORY, AUTHOR, LICENSE
      - run(**kwargs) -> ModuleResult  OR  async execute() for legacy
    
    The `execute(**kwargs)` wrapper handles:
      - Argument validation
      - Pre-run WAF check
      - Rate-limiter acquisition
      - run() execution
      - Result collection
    """
    
    # Override in subclass — maps argument names to Argument descriptors
    ARGUMENTS: Dict[str, Argument] = {}
    
    # Metadata
    NAME: str = "Base Attack Module"
    DESCRIPTION: str = "Base class for all attacks"
    CATEGORY: str = "generic"       # enumerate | attack | bypass | persist
    AUTHOR: str = ""
    LICENSE: str = "MIT"
    CWE_ID: Optional[str] = None
    SEVERITY: str = "Info"
    
    def __init__(self, target: Optional[str] = None, config: Optional[AttackConfig] = None, **kwargs):
        self.target = target
        self.config = config or AttackConfig()
        self._config = {**kwargs}
        self.rate_limiter = AdaptiveRateLimiter(self.config.rps)
        self._cache: Dict[str, Any] = {}
        self._session: Optional[httpx.AsyncClient] = None
        self._results: List[AttackResult] = []
        self._findings: List[Finding] = []
        self._waf_detected = False
        self._progress = 0.0
        self.baseline_mgr = BaselineManager()       # <-- NEW: Baseline Manager
        
    async def _establish_baseline_if_needed(self, url: str):
        """Ensure a clean baseline exists for `url`."""
        if url not in self.baseline_mgr.baselines:
            await self.baseline_mgr.record_baseline(self._session, url)

    def _verify_finding(self, result: 'AttackResult', baseline: dict = None) -> bool:
        """
        Strict verification gate. Returns True only if finding passes
        evidence‑based checks (overridable per module).
        
        Default: at least one strong indicator (not just status code).
        """
        # If the module sets a confidence < 0.3, consider it noise
        if result.confidence < 0.3:
            return False
        
        # If baseline exists, ensure response isn't just a generic error page
        if baseline and result.response:
            resp_len = len(result.response)
            base_len = baseline.get("length", 0)
            # If the response length is very close to the baseline length
            # AND the response body doesn't contain any module-specific marker,
            # it's likely a normal variation → reject.
            if abs(resp_len - base_len) < 50 and not result.evidence:
                return False
        
        return True

    def add_result_verified(self, result: AttackResult, baseline_url: str = None):
        """Add a finding only if it passes strict verification, else mark as FP."""
        baseline = self.baseline_mgr.get_baseline(baseline_url) if baseline_url else None
        if self._verify_finding(result, baseline):
            self.add_result(result)
        else:
            logger.info("Finding rejected by strict verification: %s", result.vulnerability_type)
            # Auto-mark in the Brain as false positive
            try:
                from modules.learning_core import brain_instance
                brain_instance.mark_as_false_positive(
                    finding_hash="auto_" + hashlib.md5(json.dumps(result.to_dict()).encode()).hexdigest()[:12],
                    reason="Auto-rejected by strict verification"
                )
            except Exception:
                pass
        
    async def __aenter__(self):
        """Initialize HTTP session."""
        # Build client kwargs
        client_kwargs = {
            "timeout": httpx.Timeout(self.config.timeout),
            "follow_redirects": self.config.follow_redirects,
            "verify": self.config.verify_ssl,
            "headers": {
                "User-Agent": self.config.user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                **self.config.headers
            },
            "cookies": self.config.cookies
        }
        
        # Add proxies only if configured (httpx uses 'proxy' singular in newer versions)
        if self.config.proxies:
            client_kwargs["proxy"] = self.config.proxies
        
        self._session = httpx.AsyncClient(**client_kwargs)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Close HTTP session."""
        if self._session:
            await self._session.aclose()
    
    def _get_cache_key(self, url: str, method: str = "GET", data: Optional[Dict] = None) -> str:
        """Generate cache key for request."""
        key_data = f"{method}:{url}:{json.dumps(data or {})}"
        return hashlib.md5(key_data.encode()).hexdigest()
    
    async def _request(self, method: str, url: str, **kwargs) -> Optional[httpx.Response]:
        """
        Make HTTP request with rate limiting, caching, and retry logic.
        """
        # Check cache
        if self.config.cache_responses:
            cache_key = self._get_cache_key(url, method, kwargs.get('data') or kwargs.get('json'))
            if cache_key in self._cache:
                logger.debug(f"Cache hit for {url}")
                return self._cache[cache_key]
        
        # Rate limiting
        if self.config.rate_limit_enabled:
            await self.rate_limiter.acquire()
        
        # Make request with retries
        last_exception = None
        for attempt in range(self.config.max_retries):
            try:
                response = await self._session.request(method, url, **kwargs)
                
                # Cache response
                if self.config.cache_responses:
                    self._cache[cache_key] = response
                
                # Record success/failure
                if response.status_code < 400:
                    self.rate_limiter.record_success()
                else:
                    self.rate_limiter.record_failure(response.status_code)
                
                # Check for WAF
                if self.config.waf_detection_enabled and not self._waf_detected:
                    self._waf_detected = await self._detect_waf(response)
                    if self._waf_detected:
                        logger.warning(f"WAF detected on {url}")
                
                return response
                
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as e:
                last_exception = e
                self.rate_limiter.record_failure()
                wait_time = min(2 ** attempt, 30)  # Exponential backoff
                logger.warning(f"Request failed (attempt {attempt+1}), waiting {wait_time}s: {e}")
                await asyncio.sleep(wait_time)
        
        logger.error(f"All retries failed for {url}")
        if last_exception:
            raise last_exception
        return None
    
    async def _detect_waf(self, response: httpx.Response) -> bool:
        """
        Detect if a WAF is present based on response characteristics.
        
        Checks for:
        - Known WAF headers
        - WAF-specific status codes
        - WAF challenge pages
        - Unusual response patterns
        """
        waf_indicators = [
            # Headers
            "x-sucuri-id", "x-sucuri-cache", "cloudflare", "cf-ray",
            "x-amz-waf", "x-akamai-transformed", "x-cdn", "x-iinfo",
            "x-cache", "x-proxy-security", "x-protected-by",
            
            # Server values
            "sucuri", "cloudflare", "akamai", "imperva", "f5",
            "citrix", "barracuda", "fortinet", "paloalto",
            
            # Status codes
            405, 418, 429, 503,
        ]
        
        # Check headers
        for header in response.headers:
            header_lower = header.lower()
            for indicator in waf_indicators:
                if indicator.lower() in header_lower:
                    return True
        
        # Check server header
        server = response.headers.get("server", "").lower()
        for indicator in waf_indicators:
            if indicator in server:
                return True
        
        # Check status code
        if response.status_code in [405, 418, 429, 503]:
            # Additional checks for false positives
            if "rate limit" in response.text.lower() or \
               "too many requests" in response.text.lower() or \
               "blocked" in response.text.lower():
                return True
        
        # Check for challenge pages
        challenge_keywords = [
            "checking your browser", "ddos protection", "access denied",
            "security challenge", "verify you are human", "captcha"
        ]
        for keyword in challenge_keywords:
            if keyword in response.text.lower():
                return True
        
        return False
    
    def _update_progress(self, progress: float):
        """Update progress and call callback if set."""
        self._progress = progress
        if self.config.progress_callback:
            self.config.progress_callback(progress)
    
    def add_result(self, result: AttackResult):
        """Add a finding to results."""
        self._results.append(result)
        logger.info(f"Found {result.severity} {result.vulnerability_type}: {result.url}")
    
    def get_results(self) -> List[AttackResult]:
        """Get all findings (legacy AttackResult format)."""
        return self._results
    
    def get_findings(self) -> List[Finding]:
        """Get all findings (new pwncat-style Finding format)."""
        return self._findings
    
    def add_finding(self, **kwargs) -> Finding:
        """
        Convenience — create and store a Finding (pwncat pattern).
        
        Args:
            title: Finding title
            description: Detailed description
            severity: Severity enum (default: Severity.INFO)
            evidence: Dict with evidence data
            waf_status: WAF detection status
            reproducible: curl one-liner or request reproduction
            url, parameter, payload, confidence, cwe_id, cvss_score: Legacy fields
        
        Returns:
            Created Finding object
        """
        f = Finding(**kwargs)
        self._findings.append(f)
        logger.info("[%s] %s — %s", f.severity.value, f.title, f.description)
        return f
    
    def get_stats(self) -> Dict[str, Any]:
        """Get attack statistics."""
        return {
            "name": self.NAME,
            "target": self.target,
            "waf_detected": self._waf_detected,
            "progress": self._progress,
            "findings_count": len(self._results),
            "findings_count_new": len(self._findings),
            "rate_limiter": self.rate_limiter.get_stats()
        }
    
    # ── Public API (pwncat pattern) ────────────────────────────────────────────
    @abstractmethod
    def run(self, **kwargs) -> ModuleResult:
        """
        Core logic — implemented by every module (pwncat pattern).
        
        Return ModuleResult(findings=[...]) or raise on failure.
        
        For legacy async support, subclasses can also implement async execute().
        """
        ...
    
    def execute(self, **kwargs) -> ModuleResult:
        """
        Wrapper called by the BBRAH orchestrator (pwncat pattern).
        
        Handles:
          1. Argument validation
          2. Pre-run hook (WAF check, rate-limiter, etc.)
          3. run() execution
          4. Result collection
          5. Post-run hook
        """
        # 1. Validate args
        validated = self._validate_args(kwargs)
        
        # 2. Pre-run hook (WAF check, rate-limiter acquisition, etc.)
        self._pre_run(validated)
        
        # 3. Run
        try:
            result = self.run(**validated)
        except Exception as exc:
            logger.exception("Module %s failed", self.NAME)
            return ModuleResult(
                module_name=self.NAME,
                success=False,
                error_message=str(exc),
            )
        
        # 4. Post-run hook
        self._post_run(result)
        return result
    
    # ── Internals ──────────────────────────────────────────────────────────────
    def _validate_args(self, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """Check required args exist, apply defaults (pwncat pattern)."""
        for name, arg in self.ARGUMENTS.items():
            if name not in kwargs:
                if arg.required:
                    raise ValueError(f"Missing required argument: {name}")
                kwargs[name] = arg.default
        return kwargs
    
    def _pre_run(self, validated: Dict[str, Any]):
        """Hook: override for WAF detection, rate-limit acquisition, etc."""
        pass
    
    def _post_run(self, result: ModuleResult):
        """Hook: log results, update database, etc."""
        for finding in result.findings:
            logger.info("[%s] %s — %s", finding.severity.value, finding.title, finding.description)
    
    # ── Legacy async execute() support ─────────────────────────────────────────
    async def _execute_async_legacy(self) -> List[AttackResult]:
        """
        Legacy async entry point for backward compatibility.
        
        Deprecated: Use execute(**kwargs) -> ModuleResult instead.
        """
        logger.info(f"Starting {self.NAME} on {self.target}")
        self._update_progress(0.0)
        
        try:
            await self._run_legacy_async()
        except Exception as e:
            logger.error(f"Attack failed: {e}", exc_info=True)
            # Add error as info finding
            self.add_result(AttackResult(
                vulnerability_type="Execution Error",
                severity="Info",
                url=self.target,
                parameter=None,
                payload=None,
                evidence=f"Attack execution failed: {str(e)}",
                confidence=1.0
            ))
        finally:
            self._update_progress(1.0)
        
        logger.info(f"Completed {self.NAME}, found {len(self._results)} issues")
        return self._results
    
    def _execute_legacy_stub(self):
        """
        Stub implementation to satisfy ABC for modules using run() pattern.
        
        Modules implementing run(**kwargs) -> ModuleResult don't need to implement
        the legacy async _run_legacy_async() method.
        """
        raise NotImplementedError("Use run(**kwargs) -> ModuleResult instead of async execute()")
    
    async def _run_legacy_async(self):
        """
        Execute the attack (legacy async). Must be implemented by subclasses.
        
        Should:
        - Use self._request() for all HTTP calls
        - Call self.add_result() for findings
        - Call self._update_progress() to track progress
        - Handle exceptions gracefully
        
        Deprecated: Implement run(**kwargs) -> ModuleResult instead.
        If you implement run(), this method will not be called.
        """
        return self._execute_legacy_stub()
    
    # ── Class method: discover all modules (pwncat pattern) ────────────────────
    @classmethod
    def all_subclasses(cls) -> Iterator[type]:
        """
        Recursively yield all AttackModule subclasses.
        
        Pattern derived from pwncat.modules.BaseModule.all_subclasses().
        """
        for subclass in cls.__subclasses__():
            yield subclass
            try:
                yield from subclass.all_subclasses()
            except RecursionError:
                # Skip if no further subclasses
                pass


# Convenience function to run multiple modules
async def run_modules(modules: List[AttackModule]) -> List[AttackResult]:
    """
    Run multiple attack modules sequentially.
    
    Args:
        modules: List of AttackModule instances
    
    Returns:
        Combined list of all AttackResult objects
    """
    all_results = []
    for module in modules:
        async with module:
            results = await module.run()
            all_results.extend(results)
    return all_results


async def run_modules_parallel(modules: List[AttackModule], max_concurrent: int = 3) -> List[AttackResult]:
    """
    Run multiple attack modules in parallel with concurrency limit.
    
    Args:
        modules: List of AttackModule instances
        max_concurrent: Maximum number of concurrent modules
    
    Returns:
        Combined list of all AttackResult objects
    """
    semaphore = asyncio.Semaphore(max_concurrent)
    
    async def run_with_semaphore(module: AttackModule) -> List[AttackResult]:
        async with semaphore:
            async with module:
                return await module.run()
    
    tasks = [run_with_semaphore(m) for m in modules]
    results_lists = await asyncio.gather(*tasks, return_exceptions=True)
    
    all_results = []
    for results in results_lists:
        if isinstance(results, Exception):
            logger.error(f"Module failed: {results}")
        else:
            all_results.extend(results)
    
    return all_results
