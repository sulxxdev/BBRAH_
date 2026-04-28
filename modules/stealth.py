"""
Bug Bounty Agent - Full Stealth System
Four pillars: Rate Control + Proxy/TOR + Header Randomization + Scan Fingerprint Randomization
Look like a human. Don't get banned. Don't get noticed.
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import asyncio
import random
import logging
import os
import socket
import time
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# PILLAR 1: USER AGENT + HEADER RANDOMIZATION
# ──────────────────────────────────────────────

USER_AGENTS_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
]

ACCEPT_POOL = [
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
]

LANG_POOL = [
    "en-US,en;q=0.9",
    "en-US,en;q=0.9,es;q=0.8",
    "en-GB,en;q=0.9,en-US;q=0.8",
    "en-US,en;q=0.5",
    "en-US,en;q=0.9,fr;q=0.8",
]

ENCODING_POOL = [
    "gzip, deflate, br",
    "gzip, deflate, br, zstd",
    "gzip, deflate",
]

# Randomize header ORDER to defeat fingerprinting
OPTIONAL_HEADERS = [
    ("DNT", "1"),
    ("Sec-GPC", "1"),
    ("Cache-Control", "max-age=0"),
    ("Pragma", "no-cache"),
]


def get_random_headers(rotate_ua: bool = True, referer: str = None) -> dict:
    """
    PILLAR 1: Full header randomization.
    Different UA, different Accept, different order every request.
    """
    ua = random.choice(USER_AGENTS_POOL)
    is_firefox = "Firefox" in ua
    is_safari  = "Safari" in ua and "Chrome" not in ua

    headers = {
        "User-Agent":       ua,
        "Accept":           random.choice(ACCEPT_POOL),
        "Accept-Language":  random.choice(LANG_POOL),
        "Accept-Encoding":  random.choice(ENCODING_POOL),
        "Connection":       "keep-alive",
    }

    # Browser-specific headers
    if not is_firefox and not is_safari:
        headers["Upgrade-Insecure-Requests"] = "1"
        if random.random() > 0.4:
            headers["Sec-Fetch-Dest"] = random.choice(["document", "empty"])
            headers["Sec-Fetch-Mode"] = random.choice(["navigate", "cors", "no-cors"])
            headers["Sec-Fetch-Site"] = random.choice(["none", "same-origin", "cross-site"])
        if random.random() > 0.6:
            headers["Sec-CH-UA-Platform"] = random.choice(['"Windows"', '"macOS"', '"Linux"'])

    if referer:
        headers["Referer"] = referer

    # Randomly sprinkle optional headers
    for key, val in OPTIONAL_HEADERS:
        if random.random() > 0.7:
            headers[key] = val

    # Shuffle header order (defeats header-order fingerprinting)
    items = list(headers.items())
    random.shuffle(items)
    return dict(items)


# ──────────────────────────────────────────────
# PILLAR 2: RATE CONTROL (adaptive + burst)
# ──────────────────────────────────────────────

class RateController:
    """
    PILLAR 2: Adaptive rate control.
    - Starts slow, speeds up if target responds fast
    - Backs off if it sees 429/503 (rate limit responses)
    - Adds jitter so requests don't look like a metronome
    """

    def __init__(self, level: str = "medium"):
        # Delays in seconds
        levels = {
            "low":       (0.05, 0.2,  50, 1.0),   # Fast -- low stealth
            "medium":    (0.2,  1.5,  10, 3.0),   # Balanced
            "high":      (1.0,  5.0,   5, 8.0),   # Slow -- high stealth
            "paranoid":  (3.0, 10.0,   3, 15.0),  # Very slow -- paranoid
        }
        self.min_delay, self.max_delay, self.burst_size, self.burst_pause = levels.get(level, levels["medium"])
        self.request_count  = 0
        self.backoff_factor = 1.0  # multiplied when we see 429s
        self.last_time      = 0.0

    async def wait(self):
        """Wait the appropriate amount before next request."""
        self.request_count += 1

        # Burst pause: every N requests take a longer break
        if self.request_count % self.burst_size == 0:
            pause = (self.burst_pause + random.uniform(0, self.burst_pause * 0.5)) * self.backoff_factor
            await asyncio.sleep(pause)
            return

        # Normal delay with jitter
        delay = random.uniform(self.min_delay, self.max_delay) * self.backoff_factor

        # Occasional human hesitation
        if random.random() > 0.97:
            delay += random.uniform(2.0, 6.0)

        await asyncio.sleep(delay)

    def on_rate_limited(self):
        """Call this when you see a 429 or 503. Backs off exponentially."""
        self.backoff_factor = min(self.backoff_factor * 2.0, 16.0)
        logger.debug(f"Rate limited -- backoff now {self.backoff_factor}x")

    def on_success(self):
        """Gradually reduce backoff on success."""
        if self.backoff_factor > 1.0:
            self.backoff_factor = max(1.0, self.backoff_factor * 0.9)


# ──────────────────────────────────────────────
# PILLAR 3: PROXY / TOR ROUTING
# ──────────────────────────────────────────────

class ProxyManager:
    """
    PILLAR 3: Proxy and TOR support.
    - Use TOR if running (port 9050/9150)
    - Use proxy list from env or file
    - Rotate proxies per request
    """

    def __init__(self, proxy_list: list[str] = None):
        self.proxies    = proxy_list or []
        self._index     = 0
        self._tor_url   = None
        self._check_tor()
        self._load_from_env()

    def _check_tor(self):
        """Check if TOR is running on localhost."""
        for port in [9050, 9150]:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=1)
                s.close()
                self._tor_url = f"socks5://127.0.0.1:{port}"
                logger.info(f"TOR detected on port {port}")
                return
            except (ConnectionRefusedError, OSError):
                pass

    def _load_from_env(self):
        """Load proxies from BOUNTY_PROXIES env var (comma-separated)."""
        env_proxies = os.environ.get("BOUNTY_PROXIES", "")
        if env_proxies:
            self.proxies.extend([p.strip() for p in env_proxies.split(",") if p.strip()])

        # Also check for single proxy
        single = os.environ.get("BOUNTY_PROXY", "")
        if single:
            self.proxies.append(single)

    def get_proxy(self) -> Optional[str]:
        """Get next proxy in rotation. Returns None if no proxies configured."""
        # Prefer TOR
        if self._tor_url:
            return self._tor_url

        if not self.proxies:
            return None

        # Round-robin rotation
        proxy = self.proxies[self._index % len(self.proxies)]
        self._index += 1
        return proxy

    def has_proxy(self) -> bool:
        return bool(self._tor_url or self.proxies)

    def status(self) -> str:
        if self._tor_url:
            return f"TOR ({self._tor_url})"
        if self.proxies:
            return f"{len(self.proxies)} proxies"
        return "No proxy (direct)"

    def build_httpx_proxies(self) -> Optional[dict]:
        """Build httpx-compatible proxy dict."""
        proxy = self.get_proxy()
        if not proxy:
            return None
        return {"http://": proxy, "https://": proxy}


# ──────────────────────────────────────────────
# PILLAR 4: SCAN FINGERPRINT RANDOMIZATION
# ──────────────────────────────────────────────

class FingerprintRandomizer:
    """
    PILLAR 4: Randomize scan fingerprint so WAFs can't pattern-match your scanner.
    - Randomize request order (don't scan endpoints alphabetically)
    - Randomize payload order within modules
    - Add decoy requests between attack requests
    - Vary request sizes
    """

    def __init__(self, level: str = "medium"):
        self.level            = level
        self.decoy_rate       = {"low": 0.0, "medium": 0.05, "high": 0.15, "paranoid": 0.3}.get(level, 0.05)
        self.randomize_order  = level in ("medium", "high", "paranoid")

    def shuffle_targets(self, urls: list) -> list:
        """Shuffle URL list so we don't scan alphabetically."""
        if not self.randomize_order:
            return urls
        shuffled = urls.copy()
        random.shuffle(shuffled)
        return shuffled

    def shuffle_payloads(self, payloads: list) -> list:
        """Shuffle payload list so attack patterns aren't predictable."""
        if not self.randomize_order:
            return payloads
        shuffled = payloads.copy()
        random.shuffle(shuffled)
        return shuffled

    def should_send_decoy(self) -> bool:
        """Returns True if we should send a decoy (innocent) request right now."""
        return random.random() < self.decoy_rate

    def get_decoy_path(self) -> str:
        """Return a random innocent-looking path for decoy requests."""
        decoys = [
            "/", "/about", "/contact", "/faq", "/help",
            "/sitemap.xml", "/robots.txt", "/favicon.ico",
            "/css/main.css", "/js/app.js", "/images/logo.png",
            "/api/health", "/api/status", "/api/version",
        ]
        return random.choice(decoys)

    def vary_payload(self, payload: str) -> str:
        """Add minor random variation to payloads to defeat exact-match WAF rules."""
        if self.level == "low":
            return payload

        variations = [
            lambda p: p,                           # unchanged
            lambda p: p + " ",                     # trailing space
            lambda p: " " + p,                     # leading space
            lambda p: p.replace("'", "\\'"),       # escaped quote
            lambda p: p.replace(" ", "\t"),        # tab instead of space
            lambda p: p.replace(" ", "\r\n"),      # CRLF injection attempt
        ]
        return random.choice(variations)(payload)


# ──────────────────────────────────────────────
# HONEYPOT DETECTION
# ──────────────────────────────────────────────

HONEYPOT_BODY_INDICATORS = [
    "honeypot", "honeytoken", "canary token", "tarpit",
    "you have been logged", "this is a trap", "intrusion detected",
]

def is_likely_honeypot(url: str, response_body: str = "", response_time: float = 0) -> bool:
    """Detect honeypots and tarpits before wasting time on them."""
    body_lower = (response_body or "").lower()

    for indicator in HONEYPOT_BODY_INDICATORS:
        if indicator in body_lower:
            logger.warning(f"Honeypot indicator found at {url}: '{indicator}'")
            return True

    # Tarpit: absurdly slow response on a simple page
    if response_time > 15.0:
        logger.warning(f"Possible tarpit at {url} -- response took {response_time:.1f}s")
        return True

    return False


# ──────────────────────────────────────────────
# MAIN STEALTH CLIENT (all 4 pillars combined)
# ──────────────────────────────────────────────

class StealthClient:
    """
    Full stealth HTTP client combining all 4 pillars:
    1. Header randomization
    2. Adaptive rate control
    3. Proxy/TOR routing
    4. Scan fingerprint randomization
    """

    def __init__(self, level: str = "medium", proxies: list[str] = None):
        self.level       = level
        self.rate        = RateController(level)
        self.proxy_mgr   = ProxyManager(proxies or [])
        self.fingerprint = FingerprintRandomizer(level)
        self._session_lang = random.choice(LANG_POOL)
        logger.debug(f"StealthClient: level={level}, proxy={self.proxy_mgr.status()}")

    def get_random_headers(self, rotate_ua: bool = True, referer: str = None) -> dict:
        return get_random_headers(rotate_ua=rotate_ua, referer=referer)

    def build_client(self, **kwargs) -> httpx.AsyncClient:
        """Build an httpx.AsyncClient with proxy if configured."""
        proxies = self.proxy_mgr.build_httpx_proxies()
        if proxies:
            kwargs["proxies"] = proxies
        kwargs.setdefault("timeout", 15.0)
        kwargs.setdefault("follow_redirects", True)
        kwargs.setdefault("verify", False)
        return httpx.AsyncClient(**kwargs)

    async def get(self, client: httpx.AsyncClient, url: str, **kwargs) -> httpx.Response:
        await self.rate.wait()
        headers = self.get_random_headers()
        headers.update(kwargs.pop("headers", {}))
        resp = await client.get(url, headers=headers, **kwargs)
        if resp.status_code in (429, 503):
            self.rate.on_rate_limited()
        else:
            self.rate.on_success()
        return resp

    async def post(self, client: httpx.AsyncClient, url: str, **kwargs) -> httpx.Response:
        await self.rate.wait()
        headers = self.get_random_headers()
        headers.update(kwargs.pop("headers", {}))
        resp = await client.post(url, headers=headers, **kwargs)
        if resp.status_code in (429, 503):
            self.rate.on_rate_limited()
        else:
            self.rate.on_success()
        return resp

    def shuffle_targets(self, urls: list) -> list:
        return self.fingerprint.shuffle_targets(urls)

    def shuffle_payloads(self, payloads: list) -> list:
        return self.fingerprint.shuffle_payloads(payloads)

    def vary_payload(self, payload: str) -> str:
        return self.fingerprint.vary_payload(payload)

    def status(self) -> dict:
        return {
            "level":         self.level,
            "proxy":         self.proxy_mgr.status(),
            "tor_detected":  self.proxy_mgr._tor_url is not None,
            "rate_backoff":  self.rate.backoff_factor,
            "requests_sent": self.rate.request_count,
        }


def get_stealth_client(level: str = "medium", proxies: list[str] = None) -> StealthClient:
    """Create a stealth client. level: low / medium / high / paranoid"""
    return StealthClient(level=level, proxies=proxies)


def get_random_user_agents() -> list[str]:
    return USER_AGENTS_POOL
