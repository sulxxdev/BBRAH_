#!/usr/bin/env python3
"""
BBRAH Adaptive Rate Limiter — PHASE 1-2 SCRIPT ARSENAL
Integrates:
  - Leaky Bucket + Token Bucket algorithms (throttled-py / PyrateLimiter pattern)
  - cortisol WAFDetector for auto-detection
  - Exponential backoff with jitter on 429/503 responses
  - WAF-aware adaptive backoff per target
  
Primary Sources:
  - throttled-py (ZhuoZhuoCrayon) — https://github.com/ZhuoZhuoCrayon/throttled-py
  - PyrateLimiter (vutran1710) — https://github.com/vutran1710/PyrateLimiter (MIT)
  - cortisol (toxy4ny) — WAF detection from https://github.com/toxy4ny/cortisol (MIT)
  
License: MIT + BSD-3 components
"""

import asyncio
import csv
import json
import logging
import time
import random
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from threading import Semaphore, Lock
from typing import Dict, Optional, Tuple, List
from enum import Enum

# Import WAF detector from our integrated module
try:
    from .waf_fingerprint import WAFDetector
except ImportError:
    try:
        from waf_fingerprint import WAFDetector
    except ImportError:
        # Fallback stub if module not available
        class WAFDetector:
            @classmethod
            def identify(cls, headers: Dict[str, str], content: str = "") -> str:
                return "Unknown"

# ------------------------------------------------------------
# Logging setup
# ------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("bbrah.rate_limiter")


# ============================================================
# SECTION 1: LEAKY BUCKET CORE (throttled-py / PyrateLimiter pattern)
# ============================================================

class LeakyBucket:
    """
    Classic Leaky Bucket rate limiter.
    Capacity = max burst, leak_rate = requests drained per second.
    Thread-safe.
    
    Source: Adapted from throttled-py and PyrateLimiter implementations
    """

    def __init__(self, capacity: int, leak_rate: float):
        self.capacity = capacity
        self.leak_rate = leak_rate          # tokens drained per second
        self._water = 0.0                   # current water level
        self._last_leak = time.monotonic()
        self._lock = threading.Lock()

    def _leak(self):
        """Drain water based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_leak
        self._water = max(0.0, self._water - elapsed * self.leak_rate)
        self._last_leak = now

    def acquire(self, tokens: float = 1.0) -> Tuple[bool, float]:
        """
        Try to add `tokens` to the bucket.
        Returns (allowed: bool, wait_time: float).
        """
        with self._lock:
            self._leak()
            if self._water + tokens <= self.capacity:
                self._water += tokens
                return True, 0.0
            # Calculate wait time before bucket has room
            wait = (self._water + tokens - self.capacity) / self.leak_rate
            return False, wait


class TokenBucket:
    """
    Token Bucket rate limiter — alternative to Leaky Bucket.
    Tokens accumulate at refill_rate, max capacity.
    Each request consumes tokens.
    
    Source: Adapted from throttled-py (BSD-3)
    """
    
    def __init__(self, capacity: int, refill_rate: float):
        self.capacity = capacity
        self.refill_rate = refill_rate      # tokens added per second
        self._tokens = float(capacity)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()
    
    def _refill(self):
        """Add tokens based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_rate)
        self._last_refill = now
    
    def acquire(self, tokens: float = 1.0) -> Tuple[bool, float]:
        """
        Try to consume `tokens` from the bucket.
        Returns (allowed: bool, wait_time: float).
        """
        with self._lock:
            self._refill()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True, 0.0
            # Calculate wait time until enough tokens accumulate
            wait = (tokens - self._tokens) / self.refill_rate
            return False, wait


class SlidingWindowCounter:
    """
    Sliding Window Counter rate limiter.
    Tracks requests in overlapping windows for smoother limiting.
    
    Source: Adapted from throttled-py patterns
    """
    
    def __init__(self, max_requests: int, window_seconds: float):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: deque = deque()
        self._lock = threading.Lock()
    
    def _cleanup(self, now: float):
        """Remove expired timestamps."""
        cutoff = now - self.window_seconds
        while self._requests and self._requests[0] < cutoff:
            self._requests.popleft()
    
    def acquire(self) -> Tuple[bool, float]:
        """
        Try to record a request.
        Returns (allowed: bool, wait_time: float).
        """
        with self._lock:
            now = time.monotonic()
            self._cleanup(now)
            
            if len(self._requests) < self.max_requests:
                self._requests.append(now)
                return True, 0.0
            
            # Calculate wait until oldest request expires
            if self._requests:
                wait = self._requests[0] + self.window_seconds - now
                return False, max(0.0, wait)
            return False, 0.0


# ============================================================
# SECTION 2: WAF STATE TRACKER (cortisol integration)
# ============================================================

@dataclass
class WAFState:
    """Per-target WAF intelligence."""
    vendor: str = "Unknown"
    is_blocking: bool = False
    block_status_codes: set = field(default_factory=lambda: {403, 406, 429, 503})
    consecutive_429s: int = 0
    consecutive_blocks: int = 0
    backoff_multiplier: float = 1.0
    last_429_time: float = 0.0
    last_block_time: float = 0.0
    grumpiness: float = 0.0  # 0.0 = happy, >0.4 = annoyed
    detected_at: float = field(default_factory=time.time)
    total_requests: int = 0
    blocked_requests: int = 0
    
    def blocking_ratio(self) -> float:
        """Calculate ratio of blocked requests."""
        if self.total_requests == 0:
            return 0.0
        return self.blocked_requests / self.total_requests


# ============================================================
# SECTION 3: ADAPTIVE RATE LIMITER (WAF-aware + multi-algorithm)
# ============================================================

class Algorithm(Enum):
    LEAKY_BUCKET = "leaky_bucket"
    TOKEN_BUCKET = "token_bucket"
    SLIDING_WINDOW = "sliding_window"
    FIXED_WINDOW = "fixed_window"


@dataclass
class RateLimitConfig:
    """Configuration for rate limiter."""
    algorithm: Algorithm = Algorithm.LEAKY_BUCKET
    requests_per_second: float = 5.0
    burst: int = 10
    max_requests_per_minute: int = 200
    base_delay: float = 1.0
    max_backoff: float = 120.0
    jitter_factor: float = 0.15
    cooldown_window: float = 30.0
    waf_detection_enabled: bool = True
    auto_tune_enabled: bool = True


class AdaptiveRateLimiter:
    """
    Combines multiple rate-limiting algorithms with WAF-aware adaptive backoff.
    
    Features:
      - Pluggable algorithms: Leaky Bucket, Token Bucket, Sliding Window
      - Per-target WAF state tracking
      - Exponential backoff on 429/403/503 responses
      - Automatic WAF detection via cortisol integration
      - Gradual recovery after cooldown period
      - Jitter to prevent synchronization patterns
    
    Based on:
      - throttled-py (ZhuoZhuoCrayon) — multi-algorithm core
      - PyrateLimiter (vutran1710) — Leaky Bucket family
      - cortisol (toxy4ny) — WAF detection
    """

    def __init__(self, config: Optional[RateLimitConfig] = None):
        self.config = config or RateLimitConfig()
        
        # Initialize algorithm-specific limiters
        self._init_limiters()
        
        # Per-target WAF states
        self._waf_states: Dict[str, WAFState] = defaultdict(WAFState)
        self._lock = threading.Lock()
        
        # Global counters
        self._total_requests = 0
        self._start_time = time.time()
        
        # Logging
        self.log_file: Optional[Path] = None
        self._ensure_log_dir()

    def _init_limiters(self):
        """Initialize rate limiting algorithms."""
        cfg = self.config
        
        # Primary limiter (configurable algorithm)
        if cfg.algorithm == Algorithm.LEAKY_BUCKET:
            self._primary_limiter = LeakyBucket(
                capacity=cfg.burst,
                leak_rate=cfg.requests_per_second
            )
        elif cfg.algorithm == Algorithm.TOKEN_BUCKET:
            self._primary_limiter = TokenBucket(
                capacity=cfg.burst,
                refill_rate=cfg.requests_per_second
            )
        elif cfg.algorithm == Algorithm.SLIDING_WINDOW:
            self._primary_limiter = SlidingWindowCounter(
                max_requests=cfg.max_requests_per_minute,
                window_seconds=60.0
            )
        else:
            # Default to Leaky Bucket
            self._primary_limiter = LeakyBucket(
                capacity=cfg.burst,
                leak_rate=cfg.requests_per_second
            )
        
        # Secondary limiter for per-minute cap (always sliding window)
        self._minute_limiter = SlidingWindowCounter(
            max_requests=cfg.max_requests_per_minute,
            window_seconds=60.0
        )

    def _ensure_log_dir(self):
        """Ensure log directory exists."""
        log_path = Path("output/rate_limits.csv")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_file = log_path
        
        if not log_path.exists():
            with open(log_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    "timestamp", "target", "algorithm", "reqs_used", 
                    "total_reqs", "waf_vendor", "backoff_multiplier", "grumpiness"
                ])

    def _log_usage(self, target: str, waf_state: WAFState):
        """Record request in CSV log."""
        if self.log_file:
            with open(self.log_file, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    time.time(),
                    target,
                    self.config.algorithm.value,
                    waf_state.total_requests,
                    self._total_requests,
                    waf_state.vendor,
                    f"{waf_state.backoff_multiplier:.2f}",
                    f"{waf_state.grumpiness:.3f}"
                ])

    def get_waf_state(self, target_id: str) -> WAFState:
        """Get or create WAF state for target."""
        return self._waf_states[target_id]

    def detect_waf(self, headers: Dict[str, str], content: str = "", target_id: str = "") -> str:
        """Detect WAF vendor from response headers/content."""
        vendor = WAFDetector.identify(headers, content)
        
        if target_id and vendor != "Unknown":
            with self._lock:
                self._waf_states[target_id].vendor = vendor
                logger.info(f"[{target_id}] WAF detected: {vendor}")
        
        return vendor

    def _calculate_jitter(self, delay: float) -> float:
        """Add randomized jitter to delay."""
        jitter_range = self.config.jitter_factor * delay
        jitter = jitter_range * (2 * random.random() - 1)
        return delay + jitter

    def _apply_waf_backoff(self, target_id: str) -> float:
        """
        Apply WAF-aware backoff based on recent blocking responses.
        Returns delay to apply (in seconds).
        """
        waf = self._waf_states[target_id]
        
        # Check if we need to apply backoff
        if waf.backoff_multiplier > 1.0:
            cooldown_delay = self.config.base_delay * waf.backoff_multiplier
            
            # Add jitter
            jittered_delay = self._calculate_jitter(cooldown_delay)
            
            # If last block was recent, enforce cooldown
            time_since_last_block = time.monotonic() - waf.last_block_time
            if time_since_last_block < self.config.cooldown_window:
                logger.debug(f"[{target_id}] Enforcing cooldown: {jittered_delay:.2f}s (multiplier={waf.backoff_multiplier:.2f})")
                return jittered_delay
            else:
                # Gradually reduce backoff after cooldown period
                with self._lock:
                    old_multiplier = waf.backoff_multiplier
                    waf.backoff_multiplier = max(1.0, waf.backoff_multiplier * 0.8)
                    if old_multiplier != waf.backoff_multiplier:
                        logger.debug(f"[{target_id}] Reduced backoff: {old_multiplier:.2f} → {waf.backoff_multiplier:.2f}")
        
        return 0.0

    def wait_if_needed(self, target_id: str = "global") -> float:
        """
        Acquire permission from rate limiter + apply WAF backoff.
        Returns actual delay applied (for logging).
        
        Flow:
          1. Check WAF backoff (if recently blocked)
          2. Acquire from primary limiter (Leaky/Token Bucket)
          3. Acquire from minute limiter (Sliding Window)
          4. Apply any necessary delays
        """
        total_delay = 0.0
        
        with self._lock:
            waf = self._waf_states[target_id]
            waf.total_requests += 1
        
        # Step 1: WAF backoff check
        waf_delay = self._apply_waf_backoff(target_id)
        if waf_delay > 0:
            time.sleep(waf_delay)
            total_delay += waf_delay
        
        # Step 2: Primary limiter (algorithm-based)
        allowed, wait = self._primary_limiter.acquire()
        if not allowed:
            wait = self._calculate_jitter(wait)
            logger.debug(f"[{target_id}] Primary limiter wait: {wait:.2f}s")
            time.sleep(wait)
            total_delay += wait
        
        # Step 3: Per-minute limiter
        allowed, wait = self._minute_limiter.acquire()
        if not allowed:
            wait = self._calculate_jitter(wait)
            logger.debug(f"[{target_id}] Minute limiter wait: {wait:.2f}s")
            time.sleep(wait)
            total_delay += wait
        
        # Log usage
        with self._lock:
            self._total_requests += 1
            waf = self._waf_states[target_id]
        
        self._log_usage(target_id, waf)
        
        return total_delay

    def report_response(self, target_id: str, status_code: int, 
                       headers: Optional[Dict[str, str]] = None,
                       content: str = ""):
        """
        Feed response status — adjusts WAF backoff on blocking responses.
        
        Blocking status codes: 403, 406, 429, 503
        On 200: gradually reduce grumpiness
        On block: increase grumpiness, apply exponential backoff
        """
        with self._lock:
            waf = self._waf_states[target_id]
            
            # Detect WAF if enabled and headers provided
            if self.config.waf_detection_enabled and headers:
                if waf.vendor == "Unknown":
                    waf.vendor = self.detect_waf(headers, content, target_id)
            
            # Check if this is a blocking response
            is_blocked = status_code in waf.block_status_codes
            
            if is_blocked:
                waf.consecutive_429s += 1
                waf.consecutive_blocks += 1
                waf.last_block_time = time.monotonic()
                waf.last_429_time = time.monotonic() if status_code in (429, 503) else waf.last_429_time
                waf.is_blocking = True
                waf.blocked_requests += 1
                
                # Increase grumpiness
                waf.grumpiness = min(1.0, waf.grumpiness + 0.15)
                
                # Exponential backoff: multiplier *= 2^consecutive_blocks, capped at MAX_BACKOFF
                exponent = min(waf.consecutive_blocks, 5)  # Cap exponent to avoid overflow
                new_multiplier = min(
                    self.config.max_backoff,
                    waf.backoff_multiplier * (2 ** exponent)
                )
                
                if new_multiplier > waf.backoff_multiplier:
                    logger.warning(
                        f"[{target_id}] Status {status_code} → Backoff increased: "
                        f"{waf.backoff_multiplier:.2f}s → {new_multiplier:.2f}s "
                        f"(grumpiness={waf.grumpiness:.2f})"
                    )
                    waf.backoff_multiplier = new_multiplier
                    
            elif status_code == 200:
                # Success — reduce counters and grumpiness
                waf.consecutive_429s = max(0, waf.consecutive_429s - 1)
                waf.consecutive_blocks = max(0, waf.consecutive_blocks - 1)
                waf.grumpiness = max(0.0, waf.grumpiness - 0.05)
                
                # Auto-tune: if grumpiness is low, reduce backoff faster
                if waf.grumpiness < 0.2 and waf.backoff_multiplier > 1.0:
                    waf.backoff_multiplier = max(1.0, waf.backoff_multiplier * 0.7)
                    logger.debug(f"[{target_id}] Auto-tuned backoff down to {waf.backoff_multiplier:.2f}")
            
            # Update grumpiness based on blocking ratio
            blocking_ratio = waf.blocking_ratio()
            if blocking_ratio > 0.3:  # More than 30% blocked
                waf.grumpiness = min(1.0, waf.grumpiness + 0.1)
                logger.warning(f"[{target_id}] High blocking ratio: {blocking_ratio:.1%}, grumpiness={waf.grumpiness:.2f}")

    def get_stats(self, target_id: str = "global") -> Dict:
        """Get statistics for a target."""
        waf = self._waf_states.get(target_id, WAFState())
        uptime = time.time() - self._start_time
        
        return {
            "target": target_id,
            "total_requests": waf.total_requests,
            "blocked_requests": waf.blocked_requests,
            "blocking_ratio": waf.blocking_ratio(),
            "waf_vendor": waf.vendor,
            "is_blocking": waf.is_blocking,
            "grumpiness": waf.grumpiness,
            "backoff_multiplier": waf.backoff_multiplier,
            "consecutive_blocks": waf.consecutive_blocks,
            "algorithm": self.config.algorithm.value,
            "rps": self.config.requests_per_second,
            "burst": self.config.burst,
            "uptime_seconds": uptime,
            "avg_rps": waf.total_requests / uptime if uptime > 0 else 0
        }

    def reset_target(self, target_id: str):
        """Reset WAF state for a specific target."""
        with self._lock:
            if target_id in self._waf_states:
                del self._waf_states[target_id]
                logger.info(f"[{target_id}] WAF state reset")

    def global_stats(self) -> Dict:
        """Get global statistics across all targets."""
        uptime = time.time() - self._start_time
        total_reqs = sum(w.total_requests for w in self._waf_states.values())
        total_blocked = sum(w.blocked_requests for w in self._waf_states.values())
        
        return {
            "total_targets": len(self._waf_states),
            "total_requests": total_reqs,
            "total_blocked": total_blocked,
            "global_blocking_ratio": total_blocked / total_reqs if total_reqs > 0 else 0,
            "uptime_seconds": uptime,
            "avg_rps": total_reqs / uptime if uptime > 0 else 0,
            "algorithm": self.config.algorithm.value
        }


# ============================================================
# SECTION 4: ASYNC WRAPPER (for aiohttp/httpx integration)
# ============================================================

class AsyncAdaptiveLimiter:
    """
    Async wrapper for AdaptiveRateLimiter.
    Use with aiohttp, httpx, or other async HTTP clients.
    """
    
    def __init__(self, config: Optional[RateLimitConfig] = None):
        self.sync_limiter = AdaptiveRateLimiter(config)
    
    async def wait_if_needed(self, target_id: str = "global") -> float:
        """Async version of wait_if_needed."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, 
            self.sync_limiter.wait_if_needed, 
            target_id
        )
    
    def report_response(self, target_id: str, status_code: int,
                       headers: Optional[Dict[str, str]] = None,
                       content: str = ""):
        """Report response (sync operation, safe to call from async context)."""
        self.sync_limiter.report_response(target_id, status_code, headers, content)
    
    async def safe_request(self, session, url: str, target_id: Optional[str] = None,
                          **kwargs):
        """
        Perform HTTP request with automatic rate limiting.
        
        Usage with aiohttp:
            async with aiohttp.ClientSession() as session:
                limiter = AsyncAdaptiveLimiter()
                resp = await limiter.safe_request(session, "https://target.com/api")
        """
        if target_id is None:
            from urllib.parse import urlparse
            target_id = urlparse(url).hostname or "global"
        
        # Wait for rate limiter
        delay = await self.wait_if_needed(target_id)
        if delay > 0.1:
            logger.debug(f"[{target_id}] Delayed {delay:.2f}s before request")
        
        # Make request
        async with session.get(url, **kwargs) as resp:
            # Extract headers and content for WAF detection
            headers_dict = dict(resp.headers)
            content = await resp.text() if resp.status != 429 else ""
            
            # Report response to adjust backoff
            self.report_response(target_id, resp.status, headers_dict, content)
            
            return resp
    
    def get_stats(self, target_id: str = "global") -> Dict:
        """Get statistics for a target."""
        return self.sync_limiter.get_stats(target_id)


# ============================================================
# SECTION 5: LEGACY COMPATIBILITY WRAPPERS
# ============================================================

class RateLimiter:
    """
    Legacy compatibility wrapper — maintains API from original rate_limiter.py
    but uses new AdaptiveRateLimiter under the hood.
    """
    
    def __init__(
        self,
        rps: float = 1.0,
        max_reqs: int = 200,
        burst: int = 5,
        window_min: int = 1,
        log_file: Optional[Path] = None,
    ):
        self.config = RateLimitConfig(
            algorithm=Algorithm.LEAKY_BUCKET,
            requests_per_second=rps,
            burst=burst,
            max_requests_per_minute=max_reqs,
        )
        self._limiter = AdaptiveRateLimiter(self.config)
        self.adaptive_stealth = None  # For legacy compatibility
        self.total_reqs = 0
        self.rps = rps
        self.max_reqs = max_reqs
        self.burst = burst
        self.window_sec = window_min * 60
        self.requests: Dict[str, deque] = defaultdict(lambda: deque(maxlen=max_reqs * 2))
        self.log_file = log_file or Path("output/limits.csv")
        
        logger.info(f"Legacy RateLimiter initialized: RPS={rps}, burst={burst}, max_reqs={max_reqs}")

    def wait(self, target: str = "global") -> None:
        """Block until a request slot becomes available."""
        self._limiter.wait_if_needed(target)
        self.total_reqs += 1
        
        # Legacy adaptive stealth check
        if self.adaptive_stealth and hasattr(self.adaptive_stealth, 'grumpiness'):
            if self.adaptive_stealth.grumpiness > 0.4:
                logger.warning("WAF grumpiness high (%.2f) – halving RPS", self.adaptive_stealth.grumpiness)
                self.rps = max(0.1, self.rps / 2)

    async def await_async(self, target: str = "global") -> None:
        """Async version of wait()."""
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self.wait, target)


class StealthLimiter:
    """
    Legacy StealthLimiter — combines RateLimiter with scope-specific limits.
    Maintains backward compatibility with existing code.
    """
    
    def __init__(self, args):
        from modules.rate_limiter import load_scope_limits, ProgramLimits
        
        # Load scope limits
        scope_limits = load_scope_limits(Path(args.scope_file)) if hasattr(args, "scope_file") else {}
        
        # Determine base limits
        base_rps = getattr(args, "rps", 1.0)
        base_max = getattr(args, "max_reqs", 200)
        
        # Create limiters per domain
        self.limiters: Dict[str, RateLimiter] = {}
        self.default_limiter = RateLimiter(
            rps=base_rps,
            max_reqs=base_max,
            burst=getattr(args, "burst", 5),
            window_min=getattr(args, "window", 1),
            log_file=Path("output/limits.csv"),
        )
        
        # Pre-populate with scope-specific limits
        for domain, prog_limits in scope_limits.items():
            self.limiters[domain] = RateLimiter(
                rps=prog_limits.rps,
                max_reqs=prog_limits.max_reqs,
                burst=getattr(args, "burst", 5),
                window_min=getattr(args, "window", 1),
                log_file=Path("output/limits.csv"),
            )
        
        # Legacy AdaptiveStealth instance
        try:
            from modules.stealth import AdaptiveStealth
            self.adaptive_stealth = AdaptiveStealth()
        except ImportError:
            self.adaptive_stealth = type('AdaptiveStealth', (), {'grumpiness': 0.0})()
        
        self.default_limiter.adaptive_stealth = self.adaptive_stealth
        for limiter in self.limiters.values():
            limiter.adaptive_stealth = self.adaptive_stealth
        
        self.halt_threshold = 0.9
        
        logger.info("StealthLimiter initialized with scope-aware rate limiting")

    def get_limiter(self, url: str) -> RateLimiter:
        """Return the correct limiter for a given URL."""
        from urllib.parse import urlparse
        hostname = urlparse(url).hostname or "global"
        for domain, limiter in self.limiters.items():
            if hostname.endswith(domain):
                return limiter
        return self.default_limiter

    async def safe_request(self, session, url: str, **kwargs):
        """Async HTTP request with rate limiting and WAF monitoring."""
        limiter = self.get_limiter(url)
        await limiter.await_async(url)
        
        # Check global usage halt
        if limiter.total_reqs >= limiter.max_reqs * self.halt_threshold:
            logger.warning("Reached %d%% of global request cap – pausing", int(self.halt_threshold * 100))
            await asyncio.sleep(10)
        
        async with session.get(url, **kwargs) as resp:
            # Update AdaptiveStealth
            if hasattr(self.adaptive_stealth, 'monitor_waf'):
                config = self.adaptive_stealth.monitor_waf(resp)
                await asyncio.sleep(config.get("jitter", 0))
            return resp

    def nuclei_flags(self) -> str:
        """Generate Nuclei rate-limiting flags."""
        rps_int = int(self.default_limiter.rps)
        max_per_min = self.default_limiter.max_reqs
        return f"-rl {rps_int} -rlm {max_per_min}"


# ============================================================
# SECTION 6: DEMO & CLI
# ============================================================

async def demo():
    """Demonstrate AdaptiveRateLimiter capabilities."""
    print("=" * 70)
    print("BBRAH Adaptive Rate Limiter — PHASE 1-2 SCRIPT ARSENAL")
    print("=" * 70)
    
    # Demo 1: Leaky Bucket with simulated 429s
    print("\n[Demo 1] Leaky Bucket with WAF-aware backoff")
    print("-" * 50)
    
    config = RateLimitConfig(
        algorithm=Algorithm.LEAKY_BUCKET,
        requests_per_second=3.0,
        burst=5,
        max_requests_per_minute=60,
        base_delay=1.0,
        max_backoff=30.0,
    )
    
    limiter = AdaptiveRateLimiter(config)
    target = "https://target.example/api"
    
    for i in range(15):
        delay = limiter.wait_if_needed(target)
        
        # Simulate occasional 429 responses
        if i % 5 == 3:
            status = 429
            limiter.report_response(target, status)
            print(f"[{i:02d}] Request sent → Status {status} (DELAYED, backoff increasing)")
        else:
            status = 200
            limiter.report_response(target, status)
            print(f"[{i:02d}] Request sent → Status {status} (delay={delay:.2f}s)")
    
    # Show final stats
    stats = limiter.get_stats(target)
    print(f"\nFinal Stats for {target}:")
    print(f"  Total Requests: {stats['total_requests']}")
    print(f"  Blocked: {stats['blocked_requests']} ({stats['blocking_ratio']:.1%})")
    print(f"  WAF Vendor: {stats['waf_vendor']}")
    print(f"  Grumpiness: {stats['grumpiness']:.2f}")
    print(f"  Backoff Multiplier: {stats['backoff_multiplier']:.2f}x")
    
    # Demo 2: Algorithm comparison
    print("\n\n[Demo 2] Algorithm Comparison")
    print("-" * 50)
    
    for algo in [Algorithm.LEAKY_BUCKET, Algorithm.TOKEN_BUCKET, Algorithm.SLIDING_WINDOW]:
        config.algorithm = algo
        test_limiter = AdaptiveRateLimiter(config)
        
        start = time.time()
        for _ in range(10):
            test_limiter.wait_if_needed("test")
        elapsed = time.time() - start
        
        print(f"  {algo.value:15s}: 10 requests in {elapsed:.2f}s ({10/elapsed:.1f} req/s)")
    
    print("\n" + "=" * 70)
    print("Demo complete! Check output/rate_limits.csv for detailed logs.")
    print("=" * 70)


def create_parser():
    """Create argument parser for CLI usage."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="BBRAH Adaptive Rate Limiter — WAF-aware, multi-algorithm",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m modules.rate_limiter --algo leaky_bucket --rps 2.0 --burst 5
  python -m modules.rate_limiter --demo
  python -m modules.rate_limiter --nuclei-flags
        """
    )
    
    parser.add_argument(
        "--algo", 
        choices=["leaky_bucket", "token_bucket", "sliding_window"],
        default="leaky_bucket",
        help="Rate limiting algorithm (default: leaky_bucket)"
    )
    parser.add_argument("--rps", type=float, default=5.0, help="Requests per second (default: 5.0)")
    parser.add_argument("--burst", type=int, default=10, help="Burst allowance (default: 10)")
    parser.add_argument("--max-per-min", type=int, default=200, help="Max requests per minute (default: 200)")
    parser.add_argument("--base-delay", type=float, default=1.0, help="Base backoff delay in seconds (default: 1.0)")
    parser.add_argument("--max-backoff", type=float, default=120.0, help="Maximum backoff in seconds (default: 120)")
    parser.add_argument("--jitter", type=float, default=0.15, help="Jitter factor 0.0-1.0 (default: 0.15)")
    parser.add_argument("--no-waf-detect", action="store_true", help="Disable automatic WAF detection")
    parser.add_argument("--no-auto-tune", action="store_true", help="Disable automatic backoff tuning")
    parser.add_argument("--demo", action="store_true", help="Run demonstration")
    parser.add_argument("--nuclei-flags", action="store_true", help="Print Nuclei rate-limit flags and exit")
    parser.add_argument("--profile", choices=["stealth", "normal", "fast"], default="stealth",
                       help="Preset profile (stealth=conservative, fast=aggressive)")
    
    return parser


if __name__ == "__main__":
    parser = create_parser()
    args = parser.parse_args()
    
    if args.demo:
        asyncio.run(demo())
    elif args.nuclei_flags:
        # Print Nuclei-compatible flags
        rps = int(args.rps)
        max_per_min = args.max_per_min
        print(f"-rl {rps} -rlm {max_per_min}")
    else:
        # Interactive mode
        print("=" * 70)
        print("BBRAH Adaptive Rate Limiter — Interactive Mode")
        print("=" * 70)
        
        # Map profile to settings
        if args.profile == "stealth":
            args.rps = min(args.rps, 1.0)
            args.burst = min(args.burst, 3)
        elif args.profile == "fast":
            args.rps = max(args.rps, 10.0)
            args.burst = max(args.burst, 20)
        
        config = RateLimitConfig(
            algorithm=Algorithm[args.algo.upper()],
            requests_per_second=args.rps,
            burst=args.burst,
            max_requests_per_minute=args.max_per_min,
            base_delay=args.base_delay,
            max_backoff=args.max_backoff,
            jitter_factor=args.jitter,
            waf_detection_enabled=not args.no_waf_detect,
            auto_tune_enabled=not args.no_auto_tune,
        )
        
        limiter = AdaptiveRateLimiter(config)
        
        print(f"\nConfiguration:")
        print(f"  Algorithm: {config.algorithm.value}")
        print(f"  RPS: {config.requests_per_second}")
        print(f"  Burst: {config.burst}")
        print(f"  Max/min: {config.max_requests_per_minute}")
        print(f"  WAF Detection: {'enabled' if config.waf_detection_enabled else 'disabled'}")
        print(f"  Auto-tune: {'enabled' if config.auto_tune_enabled else 'disabled'}")
        print(f"\nReady! Use limiter.wait_if_needed('target_id') before each request.")
        print(f"Use limiter.report_response('target_id', status_code) after each response.")
        print(f"\nLogs written to: {limiter.log_file}")
