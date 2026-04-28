"""
Header Rotator v1.0 - BrowserProfiles with Client Hints & Rotations
Intelligent header rotation with referer chain simulation.
"""
import random
from typing import Dict, List, Optional
from urllib.parse import urlparse
from modules.ghost_client import PROFILES, BrowserProfile
import logging

logger = logging.getLogger(__name__)


class HeaderRotator:
    """Intelligent header rotation with referer chain simulation."""

    def __init__(self, primary_profile: str = "chrome136"):
        self.primary_key = primary_profile
        self.primary_profile = PROFILES.get(primary_profile, PROFILES["chrome136"])
        self.session_navigation_stack: List[str] = []
        self.last_domain: Optional[str] = None

    def get_headers(
        self,
        url: str,
        force_profile: Optional[str] = None,
        preserve_session: bool = True,
    ) -> Dict[str, str]:
        """
        Generate realistic headers with:
        - Matching client hints
        - Proper Sec-Fetch-* based on navigation context
        - Intra-site or cross-site referer
        """
        profile = PROFILES.get(force_profile, self.primary_profile) if force_profile else self.primary_profile

        headers = profile.to_headers().copy()

        # Fetch metadata headers
        parsed = urlparse(url)
        current_origin = f"{parsed.scheme}://{parsed.netloc}"

        if preserve_session and self.last_domain and self.last_domain == parsed.netloc:
            # Same site navigation
            headers["Sec-Fetch-Site"] = "same-origin"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Dest"] = "document"

            # Intra-site referer
            if self.session_navigation_stack:
                headers["Referer"] = random.choice(self.session_navigation_stack[-3:])
            else:
                headers["Referer"] = f"{current_origin}/"
        else:
            # New navigation or cross-site
            headers["Sec-Fetch-Site"] = "cross-site" if self.last_domain else "none"
            headers["Sec-Fetch-Mode"] = "navigate"
            headers["Sec-Fetch-Dest"] = "document"
            headers["Referer"] = "https://www.google.com/" if self.last_domain else headers.get("Referer", "")

        # Update base headers
        headers.update({
            "Upgrade-Insecure-Requests": "1",
            "Connection": "keep-alive",
            "Cache-Control": "max-age=0" if random.random() > 0.3 else "no-cache",
        })

        self.last_domain = parsed.netloc
        if len(self.session_navigation_stack) > 10:
            self.session_navigation_stack.pop(0)
        self.session_navigation_stack.append(url)

        return headers

    def rotate_profile(self) -> str:
        """Occasionally rotate to a different profile (avoids fingerprint consistency issues)."""
        available = list(PROFILES.keys())
        new_profile = random.choice([p for p in available if p != self.primary_key])
        logger.debug(f"Rotating browser profile: {self.primary_key} → {new_profile}")
        self.primary_key = new_profile
        self.primary_profile = PROFILES[new_profile]
        return new_profile

    def get_matching_user_agent(self, profile: str) -> str:
        """Get the correct UA string for a profile."""
        return PROFILES.get(profile, self.primary_profile).user_agent
