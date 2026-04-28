"""
Jitter Engine v1.0 - Behavioral Timing That Fools ML
Human-like request timing with ML-resistant patterns.
"""
import random
import time
import math
import logging
import asyncio
from enum import Enum
from typing import Optional, Dict, Any
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


class ActionType(Enum):
    """Different actions have different human timing patterns."""
    PAGE_LOAD = "page_load"      # Reading a new page (medium pause)
    CLICK = "click"              # Clicking a link (short pause)
    FORM_SUBMIT = "form_submit"  # Filling form (longer decision pause)
    API_CALL = "api_call"        # AJAX/SPA navigation (quick)
    RECON = "recon"              # Scanning endpoints (variable)
    IDLE = "idle"                # Extended break between sessions


@dataclass
class TimingConfig:
    """Timing parameters for different action types."""
    base_delay: float
    jitter_std: float
    long_pause_prob: float = 0.1  # Probability of extra reading time
    long_pause_range: tuple = (2.0, 8.0)
    burst_delay: float = 0.3


TIMING_PRESETS = {
    ActionType.PAGE_LOAD: TimingConfig(2.5, 0.8, 0.15, (3.0, 12.0)),
    ActionType.CLICK: TimingConfig(0.8, 0.3, 0.05, (1.5, 4.0)),
    ActionType.FORM_SUBMIT: TimingConfig(3.5, 1.2, 0.2, (4.0, 15.0)),
    ActionType.API_CALL: TimingConfig(0.4, 0.15, 0.02, (1.0, 2.5)),
    ActionType.RECON: TimingConfig(1.5, 0.5, 0.1, (2.0, 6.0)),
    ActionType.IDLE: TimingConfig(30.0, 10.0, 0.0),
}


class JitterEngine:
    """Human-like request timing with ML-resistant patterns."""

    def __init__(self, heat_slowdown_factor: float = 1.15, max_slowdown: float = 3.0):
        self.session_start = time.time()
        self.request_count = 0
        self.last_action_time = time.time()
        self.action_history: list = []
        self.heat_slowdown_factor = heat_slowdown_factor
        self.max_slowdown = max_slowdown
        self.consecutive_requests = 0
        self.burst_active = False

    def _calculate_heat_slowdown(self) -> float:
        """Session gets slower over time — human fatigue simulation."""
        elapsed_hours = (time.time() - self.session_start) / 3600
        # Exponential growth capped at max_slowdown
        slowdown = min(
            self.max_slowdown,
            1.0 + (self.heat_slowdown_factor - 1.0) * (1 - math.exp(-elapsed_hours / 2))
        )
        return slowdown

    def _skewed_gaussian(self, mean: float, std: float, skew: float = 0.3) -> float:
        """Generate skewed Gaussian — humans don't produce perfect normal distributions."""
        # Box-Muller with skew transformation
        u1, u2 = random.random(), random.random()
        z = math.sqrt(-2 * math.log(u1)) * math.cos(2 * math.pi * u2)
        skewed = z + skew * (z ** 2 - 1) / 2  # Cornish-Fisher expansion
        return max(0.05, mean + skewed * std)

    def human_delay(
        self,
        action_type: ActionType = ActionType.RECON,
        base_override: Optional[float] = None,
    ) -> float:
        """
        Calculate delay with:
        - Action-specific base timing
        - Skewed jitter (not perfect Gaussian)
        - Session heat slowdown
        - Occasional "reading pauses"
        - Burst detection avoidance
        """
        config = TIMING_PRESETS[action_type]
        base = base_override if base_override is not None else config.base_delay

        # Apply heat slowdown
        base *= self._calculate_heat_slowdown()

        # Apply skewed jitter
        delay = self._skewed_gaussian(base, config.jitter_std, skew=0.25)

        # Check for long pause (simulated reading/thinking)
        if random.random() < config.long_pause_prob:
            long_pause = random.uniform(*config.long_pause_range)
            delay += long_pause * self._calculate_heat_slowdown()
            logger.debug(f"Adding long reading pause: +{long_pause:.2f}s")

        # Burst detection: if we've made too many quick requests, insert cooldown
        time_since_last = time.time() - self.last_action_time
        if time_since_last < 0.5:
            self.consecutive_requests += 1
        else:
            self.consecutive_requests = max(0, self.consecutive_requests - 1)

        if self.consecutive_requests > 8:
            cooldown = random.uniform(4.0, 12.0)
            delay += cooldown
            logger.info(f"High request rate detected — inserting cooldown: +{cooldown:.2f}s")
            self.consecutive_requests = 0

        # Ensure minimum
        delay = max(0.15, delay)

        # Clamp to reasonable maximum (for paranoid profile)
        delay = min(15.0, delay)

        self.last_action_time = time.time()
        self.request_count += 1
        return delay

    def sleep(self, action_type: ActionType = ActionType.RECON):
        """Execute the calculated delay."""
        delay = self.human_delay(action_type)
        time.sleep(delay)
        return delay

    async def async_sleep(self, action_type: ActionType = ActionType.RECON):
        """Async version."""
        delay = self.human_delay(action_type)
        await asyncio.sleep(delay)
        return delay

    def reset_session_heat(self):
        """Reset session heat (new browser window simulation)."""
        self.session_start = time.time()
        self.request_count = 0
        self.consecutive_requests = 0
        logger.debug("Session heat reset")

    def get_session_summary(self) -> Dict[str, Any]:
        """Return session metrics for logging."""
        return {
            "session_duration": time.time() - self.session_start,
            "total_requests": self.request_count,
            "avg_request_interval": (time.time() - self.session_start) / max(1, self.request_count),
            "heat_slowdown": self._calculate_heat_slowdown(),
        }
