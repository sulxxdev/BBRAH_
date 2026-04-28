"""
Deep Diver Mode - Authenticated deep scanning for complex endpoints (PHASE 5k)
Prioritizes endpoints with more parameters and authentication gates
"""

import asyncio
import aiohttp
import logging
from typing import List, Dict, Optional
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs
import json
from pathlib import Path

logger = logging.getLogger(__name__)

@dataclass
class PrioritizedEndpoint:
    url: str
    param_count: int
    is_authenticated: bool
    priority_score: float

class DeepDiver:
    """Authenticated deep scan for complex endpoints (PHASE 5k)."""

    def __init__(self, session: aiohttp.ClientSession, auth_cookies: Optional[Dict] = None,
                 auth_header: Optional[Dict] = None):
        self.session = session
        if auth_cookies:
            self.session.cookie_jar.update_cookies(auth_cookies)
        if auth_header:
            self.session.headers.update(auth_header)

    def _score_endpoint(self, url: str) -> PrioritizedEndpoint:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        param_count = len(params)
        # Heuristic for authenticated pages
        is_auth = any(p in url.lower() for p in ['/dashboard', '/admin', '/account', '/profile', '/api/user', '/settings', '/billing'])
        # Score: param count * 10 + 50 if authenticated
        score = param_count * 10.0 + (50.0 if is_auth else 0.0)
        return PrioritizedEndpoint(url, param_count, is_auth, score)

    def prioritize(self, endpoints: List[str]) -> List[PrioritizedEndpoint]:
        scored = [self._score_endpoint(ep) for ep in endpoints]
        return sorted(scored, key=lambda x: x.priority_score, reverse=True)

    async def deep_scan(self, endpoints: List[str], delay: float = 1.0, stealth_profile: str = 'normal'):
        """Scan prioritized endpoints and detect logic flaws via response diffing."""
        prioritized = self.prioritize(endpoints)
        
        # Adjust delay based on stealth profile
        if stealth_profile == 'paranoid':
            delay = max(delay, 5.0)
        elif stealth_profile == 'stealth':
            delay = max(delay, 2.0)
        
        findings = []
        scanned_count = 0
        
        # Limit to top endpoints to stay stealthy
        max_endpoints = 20 if stealth_profile in ['stealth', 'paranoid'] else 50
        
        for ep in prioritized[:max_endpoints]:
            try:
                async with self.session.get(ep.url) as resp:
                    text = await resp.text()
                    if resp.status == 200:
                        logger.info(f"Deep scan OK: {ep.url} (params={ep.param_count}, auth={ep.is_authenticated})")
                        scanned_count += 1
                        # Check for logic flaws
                        logic_flaws = await self._check_logic_flaws(ep.url, text, ep)
                        if logic_flaws:
                            findings.extend(logic_flaws)
                    elif resp.status == 401 or resp.status == 403:
                        logger.debug(f"Auth required: {ep.url}")
                    else:
                        logger.debug(f"Deep scan {resp.status}: {ep.url}")
            except Exception as e:
                logger.error(f"Deep scan error {ep.url}: {e}")
            
            await asyncio.sleep(delay)
        
        logger.info(f"Deep Diver completed: scanned {scanned_count} endpoints, found {len(findings)} potential issues")
        return findings

    async def _check_logic_flaws(self, url: str, baseline_text: str, endpoint: PrioritizedEndpoint) -> List[Dict]:
        """Check for logic flaws via response diffing with modified parameters."""
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        # Test parameter manipulation for IDOR-like behavior
        for param_name, param_values in params.items():
            if param_name.lower() in ['id', 'user_id', 'account_id', 'order_id', 'item_id']:
                # Try incrementing/decrementing IDs
                for original_value in param_values:
                    try:
                        test_id = str(int(original_value) + 1)
                        modified_url = url.replace(f"{param_name}={original_value}", f"{param_name}={test_id}")
                        
                        async with self.session.get(modified_url) as resp:
                            if resp.status == 200:
                                modified_text = await resp.text()
                                # Simple heuristic: similar response structure suggests IDOR
                                if len(baseline_text) > 100 and abs(len(baseline_text) - len(modified_text)) < len(baseline_text) * 0.3:
                                    finding = {
                                        'type': 'potential_idor',
                                        'url': modified_url,
                                        'severity': 'high',
                                        'description': f'Possible IDOR via {param_name} parameter manipulation',
                                        'endpoint': endpoint.url,
                                        'confidence': 'medium'
                                    }
                                    findings.append(finding)
                                    logger.warning(f"Potential IDOR detected: {modified_url}")
                    except ValueError:
                        continue
                    except Exception as e:
                        logger.debug(f"Logic flaw test failed: {e}")
        
        return findings


def load_auth_config(auth_path: str) -> tuple[Optional[Dict], Optional[Dict]]:
    """Load authentication config from file or string."""
    cookies = None
    headers = None
    
    if auth_path.startswith('JWT='):
        jwt_token = auth_path.split('=', 1)[1]
        headers = {'Authorization': f'Bearer {jwt_token}'}
    elif Path(auth_path).exists():
        with open(auth_path, 'r') as f:
            auth_data = json.load(f)
            cookies = auth_data.get('cookies', {})
            if 'headers' in auth_data:
                headers = auth_data['headers']
            if 'jwt' in auth_data:
                if headers is None:
                    headers = {}
                headers['Authorization'] = f"Bearer {auth_data['jwt']}"
    else:
        logger.warning(f"Auth config not found: {auth_path}")
    
    return cookies, headers


async def run_deep_diver(target: str, endpoints: List[str], auth_config: Optional[str] = None, 
                         stealth_profile: str = 'normal') -> List[Dict]:
    """Main entry point for Deep Diver mode."""
    logger.info(f"Starting Deep Diver on {target} with {len(endpoints)} endpoints")
    
    cookies = None
    headers = None
    
    if auth_config:
        cookies, headers = load_auth_config(auth_config)
        if not cookies and not headers:
            logger.warning("No valid auth config loaded, proceeding without authentication")
    
    async with aiohttp.ClientSession() as session:
        diver = DeepDiver(session, auth_cookies=cookies, auth_header=headers)
        findings = await diver.deep_scan(endpoints, stealth_profile=stealth_profile)
    
    return findings
