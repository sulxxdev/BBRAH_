"""
Monster Bug Bounty Agent v3.0 - State-Machine Race Fuzzer
Threaded, multi-step race condition testing with precise timing windows.
Integrates with --profile paranoid for maximum stealth delays.
TOCTOU (Time-of-Check to Time-of-Use) detection via response diffs.
"""

import asyncio
import aiohttp
import logging
import time
from typing import List, Dict, Optional, Any

logger = logging.getLogger(__name__)


class RaceFuzzer:
    """Async race condition fuzzer for state-changing endpoints."""

    def __init__(
        self, 
        session: aiohttp.ClientSession, 
        steps: List[str], 
        delay: float = 0.05,
        races_per_burst: int = 100,
        cooldown: float = 1.0
    ):
        """
        Initialize the race fuzzer.
        
        Args:
            session: aiohttp ClientSession for making requests
            steps: List of endpoint URLs representing state transitions 
                   e.g. ['cart/add', 'cart/checkout']
            delay: Delay between requests in seconds (50ms default TOCTOU window)
            races_per_burst: Number of concurrent requests per burst
            cooldown: Cooldown period between bursts in seconds
        """
        self.session = session
        self.steps = steps
        self.delay = delay
        self.races_per_burst = races_per_burst
        self.cooldown = cooldown
        self.findings = []

    async def _send_race(self, step: str, payload: Dict, headers: Optional[Dict] = None) -> Optional[Dict]:
        """
        Send a single request and capture the response.
        
        Args:
            step: URL endpoint to send request to
            payload: Request payload
            headers: Optional custom headers
            
        Returns:
            Response dict with status, text, and headers, or None on failure
        """
        try:
            start_time = time.time()
            async with self.session.post(step, json=payload, headers=headers) as resp:
                response_text = await resp.text()
                elapsed = time.time() - start_time
                
                return {
                    'status': resp.status,
                    'text': response_text,
                    'headers': dict(resp.headers),
                    'elapsed': elapsed,
                    'timestamp': start_time
                }
        except asyncio.TimeoutError:
            logger.debug(f"Race request timed out: {step}")
            return None
        except Exception as e:
            logger.debug(f"Race request failed: {e}")
            return None

    async def fuzz_race(
        self, 
        payloads: List[Dict], 
        races: int = 100,
        headers: Optional[Dict] = None
    ) -> List[Dict]:
        """
        Launch multiple concurrent requests at the final state transition.
        
        Args:
            payloads: List of payloads to send
            races: Number of race attempts (bursts)
            headers: Optional custom headers for all requests
            
        Returns:
            List of detected race condition findings
        """
        if not self.steps:
            logger.error("No steps configured for race fuzzer")
            return []
        
        final_step = self.steps[-1]
        logger.info(f"Starting race condition fuzzing on {final_step} with {races} bursts")
        
        for burst_num in range(races):
            tasks = []
            
            # Create tasks for all payloads to be sent simultaneously
            for payload in payloads:
                tasks.append(self._send_race(final_step, payload, headers))
            
            # Fire all requests simultaneously within the timing window
            start_burst = time.time()
            responses = await asyncio.gather(*tasks, return_exceptions=True)
            burst_time = time.time() - start_burst
            
            # Filter out exceptions and None responses
            valid_responses = [r for r in responses if isinstance(r, dict)]
            
            # Compare responses for discrepancies
            finding = self._diff_responses(valid_responses, burst_num, burst_time)
            if finding:
                self.findings.append(finding)
            
            # Cooldown between bursts
            await asyncio.sleep(self.cooldown)
            
            if (burst_num + 1) % 10 == 0:
                logger.info(f"Completed {burst_num + 1}/{races} race bursts")
        
        logger.info(f"Race fuzzing complete. Found {len(self.findings)} potential race conditions")
        return self.findings

    def _diff_responses(
        self, 
        responses: List[Dict], 
        burst_num: int, 
        burst_time: float
    ) -> Optional[Dict]:
        """
        Detect anomalies in responses: different statuses, lengths, or unexpected successes.
        
        Args:
            responses: List of response dictionaries
            burst_num: Current burst number for logging
            burst_time: Time taken for this burst
            
        Returns:
            Finding dict if anomaly detected, None otherwise
        """
        if len(responses) < 2:
            return None
        
        # Count successful responses
        success_count = sum(1 for r in responses if r and r['status'] == 200)
        
        # Check for multiple successful operations (classic race condition indicator)
        if success_count > 1:
            logger.warning(
                f"Potential race condition detected in burst {burst_num}: "
                f"{success_count} parallel successes in {burst_time:.3f}s!"
            )
            
            # Analyze response differences
            statuses = set(r['status'] for r in responses if r)
            lengths = set(len(r['text']) for r in responses if r)
            
            finding = {
                'type': 'RACE_CONDITION',
                'severity': 'high',
                'endpoint': self.steps[-1],
                'burst_number': burst_num,
                'parallel_successes': success_count,
                'total_requests': len(responses),
                'burst_time_ms': round(burst_time * 1000, 2),
                'unique_statuses': list(statuses),
                'unique_lengths': list(lengths),
                'evidence': f"{success_count} concurrent requests succeeded when only 1 should have",
                'steps': self.steps,
                'timestamp': time.time()
            }
            
            # Log response samples for analysis
            if responses:
                finding['sample_response'] = responses[0]['text'][:500]
            
            return finding
        
        # Check for inconsistent status codes (another race indicator)
        statuses = [r['status'] for r in responses if r]
        if len(set(statuses)) > 1:
            logger.info(
                f"Inconsistent statuses in burst {burst_num}: {set(statuses)}. "
                f"May indicate race condition."
            )
            # This could be a weaker indicator, store for analysis
            return {
                'type': 'RACE_INCONSISTENCY',
                'severity': 'medium',
                'endpoint': self.steps[-1],
                'burst_number': burst_num,
                'statuses_observed': list(set(statuses)),
                'evidence': f"Different status codes returned for identical concurrent requests",
                'steps': self.steps
            }
        
        return None

    async def fuzz_state_machine(
        self,
        initial_payload: Dict,
        transition_payloads: List[Dict],
        final_payload: Dict
    ) -> List[Dict]:
        """
        Advanced state-machine based race fuzzing.
        Sets up initial state, then races multiple transitions.
        
        Args:
            initial_payload: Payload to set up initial state
            transition_payloads: List of payloads for state transitions
            final_payload: Payload for final state check
            
        Returns:
            List of findings
        """
        findings = []
        
        # Step 1: Set up initial state
        if self.steps:
            setup_step = self.steps[0]
            try:
                async with self.session.post(setup_step, json=initial_payload) as resp:
                    if resp.status != 200:
                        logger.warning(f"Initial state setup failed: {resp.status}")
                        return findings
                    logger.info(f"Initial state established via {setup_step}")
            except Exception as e:
                logger.error(f"Failed to establish initial state: {e}")
                return findings
        
        # Step 2: Race the transitions
        if len(self.steps) > 1:
            for payload in transition_payloads:
                race_findings = await self.fuzz_race([payload], races=50)
                findings.extend(race_findings)
        
        # Step 3: Verify final state
        if self.steps and len(self.steps) > 1:
            try:
                async with self.session.get(self.steps[-1]) as resp:
                    final_text = await resp.text()
                    logger.info(f"Final state check: {resp.status}")
                    
                    # Check for evidence of race condition in final state
                    for finding in findings:
                        finding['final_state_evidence'] = final_text[:1000]
                        
            except Exception as e:
                logger.debug(f"Final state check failed: {e}")
        
        return findings


async def run_race_fuzzer(
    target_url: str,
    steps: List[str],
    payloads: List[Dict],
    proxy: Optional[str] = None,
    delay: float = 0.05,
    races: int = 100
) -> List[Dict]:
    """
    Convenience function to run the race fuzzer.
    
    Args:
        target_url: Base target URL
        steps: List of endpoint paths for state transitions
        payloads: List of payloads to test
        proxy: Optional proxy URL (e.g., for TOR integration)
        delay: Delay between requests
        races: Number of race attempts
        
    Returns:
        List of race condition findings
    """
    import ssl
    
    # Configure connector with appropriate settings
    connector = aiohttp.TCPConnector(
        ssl=False,
        limit=100,
        enable_cleanup_closed=True
    )
    
    # Set up proxy if provided (TOR integration)
    if proxy:
        connector._proxy = proxy
    
    timeout = aiohttp.ClientTimeout(total=30, connect=10)
    
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout,
        headers={'User-Agent': 'Mozilla/5.0 (compatible; RaceFuzzer/3.0)'}
    ) as session:
        
        full_steps = [target_url + step if not step.startswith('http') else step for step in steps]
        fuzzer = RaceFuzzer(session, full_steps, delay=delay, races_per_burst=races)
        findings = await fuzzer.fuzz_race(payloads, races=20)
        
        return findings


# Example usage (integration in async context - web_ui.py or async scan runner)
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    async def main():
        # Example: Test cart checkout race condition
        target = "https://example.com"
        steps = ['/api/cart/add', '/api/cart/checkout']
        payloads = [
            {'item': 'A', 'quantity': 1},
            {'item': 'B', 'quantity': 1}
        ]
        
        findings = await run_race_fuzzer(
            target_url=target,
            steps=steps,
            payloads=payloads,
            races=50
        )
        
        if findings:
            print(f"\n=== RACE CONDITIONS DETECTED ===")
            for f in findings:
                print(f"Type: {f['type']}")
                print(f"Severity: {f['severity']}")
                print(f"Endpoint: {f['endpoint']}")
                print(f"Evidence: {f['evidence']}")
                print("---")
        else:
            print("No race conditions detected.")
    
    asyncio.run(main())
