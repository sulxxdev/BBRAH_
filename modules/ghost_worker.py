"""
Ghost Worker v1.0 - Full Ghost Protocol Integration
Complete stealth web scanner integrating all Ghost Protocol components.
"""
import asyncio
import json
import logging
from pathlib import Path
from typing import Optional, Dict, Any, List

from modules.ghost_client import GhostSession, AsyncGhostSession
from modules.jitter_engine import JitterEngine, ActionType
from modules.header_rotator import HeaderRotator
from modules.honeypot_detector import HoneypotDetector
from modules.tor_manager import TorManager

logger = logging.getLogger(__name__)


class GhostWorker:
    """
    Complete stealth web scanner integrating all Ghost Protocol components.
    """

    def __init__(
        self,
        config_path: Optional[Path] = None,
        profile: str = "chrome136",
        use_tor: bool = False,
        stealth_level: str = "paranoid",  # default, stealth, paranoid, aggressive
    ):
        self.config = self._load_config(config_path)
        self.profile = profile
        self.use_tor = use_tor
        self.stealth_level = stealth_level

        # TOR manager
        self.tor = TorManager(auto_start=use_tor) if use_tor else None

        # Timing configs per stealth level
        self.timing_configs = {
            "default": {"base_delay": 0.5, "heat_factor": 1.1},
            "stealth": {"base_delay": 1.5, "heat_factor": 1.15},
            "paranoid": {"base_delay": 3.0, "heat_factor": 1.25},
            "aggressive": {"base_delay": 0.1, "heat_factor": 1.0},
        }
        timing = self.timing_configs.get(stealth_level, self.timing_configs["stealth"])

        self.jitter = JitterEngine(heat_slowdown_factor=timing["heat_factor"])
        self.headers = HeaderRotator(primary_profile=profile)
        self.honeypot = HoneypotDetector()

        self.stats = {
            "requests_sent": 0,
            "circuits_rotated": 0,
            "session_duration": 0,
        }

    def _load_config(self, path: Optional[Path]) -> Dict:
        if path and path.exists():
            with open(path) as f:
                return json.load(f)
        return {}

    async def safe_request(self, url: str, method: str = "GET", **kwargs) -> Optional[str]:
        """
        Execute a fully stealthy request:
        1. Wait human-like delay
        2. Generate matching headers
        3. Send via TLS-impersonated session
        4. Rotate circuit if needed
        """
        # Human delay
        await self.jitter.async_sleep(ActionType.RECON)

        # Headers with referer chain
        req_headers = self.headers.get_headers(url, preserve_session=True)

        # Circuit rotation (every ~10-20 requests in paranoid mode)
        if self.use_tor and self.tor:
            if self.stats["requests_sent"] % 15 == 0 and self.stealth_level == "paranoid":
                self.tor.renew_circuit()
                self.stats["circuits_rotated"] += 1

        try:
            async with AsyncGhostSession(
                profile=self.profile,
                tor_proxy=self.use_tor,
                timeout=30,
            ) as session:
                if method.upper() == "GET":
                    resp = await session.get(url, headers=req_headers, **kwargs)
                else:
                    resp = await session.post(url, headers=req_headers, **kwargs)

                self.stats["requests_sent"] += 1
                return await resp.text()

        except Exception as e:
            logger.error(f"Request failed for {url}: {e}")
            return None

    async def safe_crawl(self, start_url: str, max_depth: int = 2) -> List[str]:
        """
        Crawl a site avoiding honeypots and with full stealth.
        Returns list of safe, visible endpoints.
        """
        discovered = []
        to_visit = [(start_url, 0)]
        visited = set()

        while to_visit:
            url, depth = to_visit.pop(0)
            if url in visited or depth > max_depth:
                continue

            html = await self.safe_request(url)
            if not html:
                continue

            visited.add(url)

            safe_links = self.honeypot.extract_safe_links(html, url)
            discovered.extend(safe_links)

            if depth < max_depth:
                to_visit.extend((link, depth + 1) for link in safe_links[:5])  # Limit breadth

        logger.info(f"Crawl complete: {len(discovered)} safe endpoints from {start_url}")
        return discovered

    def get_stats(self) -> Dict[str, Any]:
        """Return session statistics."""
        stats = self.stats.copy()
        stats.update(self.jitter.get_session_summary())
        if self.tor:
            stats["tor_ip"] = self.tor.get_current_ip()
        return stats
