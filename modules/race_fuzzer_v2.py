"""
State-Machine Race Fuzzer v2.0
Targets race conditions in state transitions.
Supports TOR proxy and stealth delays.
"""
import asyncio
import aiohttp
import time
import threading
from typing import List, Dict, Callable, Optional
from dataclasses import dataclass
import hashlib
import json
import logging

logger = logging.getLogger(__name__)


@dataclass
class WorkflowStep:
    name: str
    method: str          # 'GET' or 'POST'
    url: str
    payload: Dict
    headers: Optional[Dict] = None


class RaceFuzzer:
    def __init__(self, session: aiohttp.ClientSession, proxy: Optional[str] = None):
        self.session = session
        self.proxy = proxy

    async def _send(self, step: WorkflowStep) -> aiohttp.ClientResponse:
        kwargs = {
            'method': step.method,
            'url': step.url,
            'headers': step.headers or {},
            'proxy': self.proxy,
            'ssl': False
        }
        if step.method.upper() == 'POST':
            kwargs['json'] = step.payload
        else:
            kwargs['params'] = step.payload
        return await self.session.request(**kwargs)

    def _response_fingerprint(self, resp: aiohttp.ClientResponse, body: bytes) -> str:
        """Create a hash of status, headers, and body to detect differences."""
        hasher = hashlib.md5()
        hasher.update(str(resp.status).encode())
        for k, v in sorted(resp.headers.items()):
            hasher.update(f"{k}:{v}".encode())
        hasher.update(body)
        return hasher.hexdigest()

    async def race_transition(self, steps: List[WorkflowStep], race_window_ms: int = 50, concurrent: int = 100):
        """
        Execute steps sequentially, but at the final transition, fire many concurrent requests.
        Returns list of (fingerprint, response_text) anomalies.
        """
        if len(steps) < 2:
            raise ValueError("At least two steps required for a race.")

        # Execute pre-race steps sequentially
        for step in steps[:-1]:
            await self._send(step)
            await asyncio.sleep(0.1)  # slight delay to simulate user

        final_step = steps[-1]
        logger.info(f"Launching {concurrent} concurrent requests on {final_step.url}")

        async def single_race():
            try:
                resp = await self._send(final_step)
                body = await resp.read()
                return self._response_fingerprint(resp, body), body
            except Exception as e:
                logger.debug(f"Race request failed: {e}")
                return None, None

        # Fire all requests simultaneously
        tasks = [single_race() for _ in range(concurrent)]
        results = await asyncio.gather(*tasks)

        # Analyse differences
        fingerprints = {}
        anomalies = []
        for fp, body in results:
            if fp is None:
                continue
            fingerprints.setdefault(fp, []).append(body)

        if len(fingerprints) > 1:
            # More than one distinct response = potential race
            logger.warning(f"Race condition suspected! {len(fingerprints)} different responses.")
            for fp, bodies in fingerprints.items():
                anomalies.append({
                    'fingerprint': fp,
                    'count': len(bodies),
                    'sample_response': bodies[0][:500].decode(errors='ignore')
                })
        else:
            logger.info("No race condition detected.")

        return anomalies

    # Synchronous wrapper for compatibility with existing threading-based agent
    def sync_race(self, steps: List[WorkflowStep], race_window_ms: int = 50, concurrent: int = 100):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(self.race_transition(steps, race_window_ms, concurrent))
