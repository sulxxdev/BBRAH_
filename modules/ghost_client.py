"""
Ghost Client v1.0 - JA3/JA4 + HTTP2 Fingerprint Mastery
Enterprise-grade TLS-impersonated HTTP client with TOR support.
"""
import logging
import asyncio
import random
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, field
from curl_cffi import requests as curl_requests
from curl_cffi.requests import AsyncSession, BrowserTypeLiteral

logger = logging.getLogger(__name__)


@dataclass
class BrowserProfile:
    """Coherent browser identity across all fingerprint layers."""
    name: str
    impersonate: BrowserTypeLiteral
    user_agent: str
    sec_ch_ua: str
    sec_ch_ua_platform: str
    sec_ch_ua_mobile: str
    accept_language: str
    accept: str
    accept_encoding: str
    viewport_width: int
    viewport_height: int

    def to_headers(self) -> Dict[str, str]:
        return {
            "User-Agent": self.user_agent,
            "Sec-CH-UA": self.sec_ch_ua,
            "Sec-CH-UA-Platform": self.sec_ch_ua_platform,
            "Sec-CH-UA-Mobile": self.sec_ch_ua_mobile,
            "Accept-Language": self.accept_language,
            "Accept": self.accept,
            "Accept-Encoding": self.accept_encoding,
        }


# Real-world profiles with matching fingerprints
PROFILES = {
    "chrome136": BrowserProfile(
        name="chrome136",
        impersonate="chrome136",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        sec_ch_ua='"Chromium";v="136", "Google Chrome";v="136", "Not_A Brand";v="99"',
        sec_ch_ua_platform='"Windows"',
        sec_ch_ua_mobile="?0",
        accept_language="en-US,en;q=0.9",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        accept_encoding="gzip, deflate, br",
        viewport_width=1920,
        viewport_height=1080,
    ),
    "chrome136_android": BrowserProfile(
        name="chrome136_android",
        impersonate="chrome_android",
        user_agent="Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36",
        sec_ch_ua='"Chromium";v="136", "Google Chrome";v="136", "Not_A Brand";v="99"',
        sec_ch_ua_platform='"Android"',
        sec_ch_ua_mobile="?1",
        accept_language="en-US,en;q=0.9",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding="gzip, deflate, br",
        viewport_width=412,
        viewport_height=915,
    ),
    "safari184": BrowserProfile(
        name="safari184",
        impersonate="safari184",
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
        sec_ch_ua='"Not)A;Brand";v="99", "Safari";v="18", "Chromium";v="130"',
        sec_ch_ua_platform='"macOS"',
        sec_ch_ua_mobile="?0",
        accept_language="en-US,en;q=0.9",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding="gzip, deflate, br",
        viewport_width=1728,
        viewport_height=1117,
    ),
    "firefox133": BrowserProfile(
        name="firefox133",
        impersonate="firefox133",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        sec_ch_ua='"Firefox";v="133", "Not)A;Brand";v="8"',
        sec_ch_ua_platform='"Windows"',
        sec_ch_ua_mobile="?0",
        accept_language="en-US,en;q=0.5",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding="gzip, deflate, br",
        viewport_width=1920,
        viewport_height=1080,
    ),
    "tor145": BrowserProfile(
        name="tor145",
        impersonate="tor145",
        user_agent="Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
        sec_ch_ua='"Firefox";v="128", "Not)A;Brand";v="8"',
        sec_ch_ua_platform='"Windows"',
        sec_ch_ua_mobile="?0",
        accept_language="en-US,en;q=0.5",
        accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding="gzip, deflate",
        viewport_width=1000,
        viewport_height=900,
    ),
}


class GhostSession:
    """Enterprise-grade TLS-impersonated HTTP client with TOR support."""

    def __init__(
        self,
        profile: str = "chrome136",
        tor_proxy: bool = False,
        tor_port: int = 9050,
        cookies: Optional[Dict] = None,
        timeout: int = 30,
        max_retries: int = 3,
        verify_ssl: bool = True,
    ):
        self.profile_key = profile
        self.profile = PROFILES.get(profile, PROFILES["chrome136"])
        self.tor_proxy = tor_proxy
        self.timeout = timeout
        self.max_retries = max_retries

        proxy_dict = None
        if tor_proxy:
            proxy_dict = {
                "http": f"socks5://127.0.0.1:{tor_port}",
                "https": f"socks5://127.0.0.1:{tor_port}",
            }

        self.session = curl_requests.Session(
            impersonate=self.profile.impersonate,
            proxies=proxy_dict,
            timeout=timeout,
            verify=verify_ssl,
        )

        if cookies:
            self.session.cookies.update(cookies)

        self._setup_headers()

        logger.info(
            f"GhostSession initialized: {self.profile.name} | TOR: {tor_proxy} | "
            f"JA3/JA4 fingerprint: {self.profile.impersonate}"
        )

    def _setup_headers(self):
        """Apply full browser header set with matching client hints."""
        headers = self.profile.to_headers()
        headers.update({
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-User": "?1",
            "Sec-Fetch-Dest": "document",
            "Connection": "keep-alive",
        })
        self.session.headers.update(headers)

    def update_referer(self, url: str, intra_site: bool = True):
        """Rotate referer for realistic navigation pattern."""
        from urllib.parse import urlparse
        parsed = urlparse(url)

        if intra_site:
            # Simulate internal navigation
            paths = ["/", "/search", "/home", "/dashboard", "/profile", "/settings"]
            referer_path = random.choice(paths)
            referer = f"{parsed.scheme}://{parsed.netloc}{referer_path}"
        else:
            referer = f"{parsed.scheme}://{parsed.netloc}/"

        self.session.headers.update({"Referer": referer})

    def request(self, method: str, url: str, **kwargs) -> curl_requests.Response:
        """Execute a request with automatic retry and header refresh."""
        for attempt in range(self.max_retries):
            try:
                return self.session.request(method, url, **kwargs)
            except Exception as e:
                logger.warning(f"Request failed (attempt {attempt+1}/{self.max_retries}): {e}")
                if attempt == self.max_retries - 1:
                    raise
                import time
                time.sleep(2 ** attempt)  # Exponential backoff

    def get(self, url: str, **kwargs) -> curl_requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> curl_requests.Response:
        return self.request("POST", url, **kwargs)

    def close(self):
        self.session.close()


class AsyncGhostSession:
    """Async version for high-throughput stealth scanning."""

    def __init__(self, profile: str = "chrome136", tor_proxy: bool = False, **kwargs):
        self.profile_key = profile
        self.profile = PROFILES.get(profile, PROFILES["chrome136"])
        self.tor_proxy = tor_proxy
        self.timeout = kwargs.get("timeout", 30)
        self._session: Optional[AsyncSession] = None
        self._proxy = None
        if tor_proxy:
            self._proxy = {
                "http": f"socks5://127.0.0.1:{kwargs.get('tor_port', 9050)}",
                "https": f"socks5://127.0.0.1:{kwargs.get('tor_port', 9050)}",
            }

    async def __aenter__(self):
        self._session = AsyncSession(
            impersonate=self.profile.impersonate,
            proxies=self._proxy,
            timeout=self.timeout,
        )
        self._session.headers.update(self.profile.to_headers())
        return self

    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()

    async def get(self, url: str, **kwargs):
        return await self._session.get(url, **kwargs)

    async def post(self, url: str, **kwargs):
        return await self._session.post(url, **kwargs)
