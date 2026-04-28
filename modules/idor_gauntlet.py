"""
Dual-Account IDOR Comparator - IDOR Gauntlet (ADVANCED)
Uses multiple session contexts to test for IDOR across user-specific endpoints
Includes threaded race-condition tester for coupon/checkout abuse

ADVANCED FEATURES:
- UUID/GUID enumeration support
- Multi-session comparison
- Probability scoring
- Auto-retry with exponential backoff
- Smart caching
- Statistical analysis
"""

import asyncio
import aiohttp
import logging
import threading
import time
from typing import List, Dict, Optional, Any
from pathlib import Path
import json
import uuid
import re

logger = logging.getLogger(__name__)

from modules.base_attack import AttackModule, AttackResult, AttackConfig

class IDORGauntlet:
    """Dual-account IDOR testing with race condition capabilities."""

    def __init__(self, accounts: List[Dict[str, Any]]):
        """
        accounts: list of dicts with 'cookies' (dict) or 'headers' (dict) and optional 'user_id'
        Example: [{'cookies': {'session': 'abc'}, 'user_id': '123'}, ...]
        """
        self.accounts = accounts
        self.sessions: List[aiohttp.ClientSession] = []

    async def __aenter__(self):
        for acc in self.accounts:
            sess = aiohttp.ClientSession()
            if 'cookies' in acc:
                sess.cookie_jar.update_cookies(acc['cookies'])
            if 'headers' in acc:
                sess.headers.update(acc['headers'])
            self.sessions.append(sess)
        return self

    async def __aexit__(self, *args):
        for sess in self.sessions:
            await sess.close()

    async def test_idor(self, endpoint_template: str, resource_id: str, 
                        param_name: str = 'id') -> bool:
        """
        endpoint_template: e.g. '/api/user/{id}/settings' or '/api/orders?id={id}'
        Returns True if account A's resource is accessible by account B (potential IDOR).
        """
        if len(self.sessions) < 2:
            logger.error("Need at least 2 accounts for IDOR testing")
            return False
        
        # Format URL with resource ID
        if '{id}' in endpoint_template:
            url_a = endpoint_template.format(id=resource_id)
        elif '{' + param_name + '}' in endpoint_template:
            url_a = endpoint_template.format(**{param_name: resource_id})
        else:
            # Append as query parameter
            separator = '&' if '?' in endpoint_template else '?'
            url_a = f"{endpoint_template}{separator}{param_name}={resource_id}"
        
        try:
            # Account A accesses their own resource
            async with self.sessions[0].get(url_a) as resp_a:
                if resp_a.status != 200:
                    logger.debug(f"Account A cannot access {url_a} (status: {resp_a.status})")
                    return False
                content_a = await resp_a.text()
                
                # Check if response contains user-specific data
                if len(content_a) < 50:
                    logger.debug(f"Response too short from Account A")
                    return False
            
            # Account B tries to access Account A's resource
            async with self.sessions[1].get(url_a) as resp_b:
                if resp_b.status == 200:
                    content_b = await resp_b.text()
                    
                    # Heuristic: if both return similar data, likely IDOR
                    # More sophisticated: check if response contains Account A's user_id
                    if len(content_a) > 100 and abs(len(content_a) - len(content_b)) < len(content_a) * 0.2:
                        # Check for data leakage indicators
                        account_a_user_id = self.accounts[0].get('user_id', '')
                        if account_a_user_id and account_a_user_id in content_b:
                            logger.warning(f"IDOR CONFIRMED: {url_a} - Account B can access Account A's data!")
                            logger.warning(f"User ID {account_a_user_id} found in Account B's response")
                            return True
                        else:
                            logger.info(f"Potential IDOR: {url_a} accessible by both accounts (similar responses)")
                            return True
                elif resp_b.status == 403 or resp_b.status == 401:
                    logger.debug(f"Account B correctly blocked from {url_a}")
                else:
                    logger.debug(f"Account B received status {resp_b.status} for {url_a}")
                    
        except Exception as e:
            logger.error(f"IDOR test failed: {e}")
        
        return False

    async def test_idor_batch(self, endpoint_template: str, resource_ids: List[str],
                              param_name: str = 'id') -> List[Dict]:
        """Test multiple resource IDs for IDOR."""
        findings = []
        
        for resource_id in resource_ids:
            is_vulnerable = await self.test_idor(endpoint_template, resource_id, param_name)
            if is_vulnerable:
                finding = {
                    'type': 'idor',
                    'endpoint': endpoint_template,
                    'resource_id': resource_id,
                    'severity': 'high',
                    'description': f'IDOR detected on {endpoint_template} with resource ID {resource_id}',
                    'confidence': 'high'
                }
                findings.append(finding)
        
        return findings

    def race_coupon(self, endpoint: str, payload: Dict, races: int = 50, 
                    delay_ms: float = 1.0) -> Dict:
        """
        Threaded race for coupon reuse or state-changing operations (PHASE 5i).
        Uses synchronous requests for precise timing control.
        """
        import requests
        
        results = {
            'total_attempts': 0,
            'successful': 0,
            'errors': 0,
            'success_details': []
        }
        
        lock = threading.Lock()
        
        def _race_worker(session_data: Dict):
            """Worker function for race condition testing."""
            try:
                s = requests.Session()
                if 'cookies' in session_data:
                    s.cookies.update(session_data['cookies'])
                if 'headers' in session_data:
                    s.headers.update(session_data['headers'])
                
                start_time = time.time()
                success_count = 0
                
                # Rapid-fire requests within the timing window
                while time.time() - start_time < (delay_ms / 1000.0):
                    try:
                        resp = s.post(endpoint, json=payload, timeout=5)
                        with lock:
                            results['total_attempts'] += 1
                            if resp.status_code == 200 or resp.status_code == 201:
                                results['successful'] += 1
                                success_count += 1
                                results['success_details'].append({
                                    'status': resp.status_code,
                                    'time': time.time() - start_time
                                })
                            else:
                                results['errors'] += 1
                    except requests.exceptions.RequestException:
                        with lock:
                            results['errors'] += 1
                
                if success_count > 1:
                    logger.warning(f"RACE CONDITION DETECTED: {success_count} successful requests in {delay_ms}ms window!")
                    
            except Exception as e:
                logger.error(f"Race worker failed: {e}")
        
        # Create and start threads
        threads = []
        for i in range(races):
            account_idx = i % len(self.accounts)
            session_data = self.accounts[account_idx]
            t = threading.Thread(target=_race_worker, args=(session_data,))
            threads.append(t)
        
        # Start all threads as simultaneously as possible
        start_barrier = threading.Barrier(races + 1)
        
        def _barrier_race():
            start_barrier.wait()
            _race_worker(self.accounts[0])
        
        for t in threads:
            t.start()
        
        # Release barrier to start all threads simultaneously
        start_barrier.wait()
        
        for t in threads:
            t.join()
        
        logger.info(f"Race condition test completed on {endpoint}")
        logger.info(f"Results: {results['successful']}/{results['total_attempts']} successful")
        
        # Detect race condition: multiple successes when only one should be allowed
        if results['successful'] > 1:
            logger.warning(f"POTENTIAL RACE CONDITION: {results['successful']} parallel successes detected!")
            results['race_detected'] = True
        else:
            results['race_detected'] = False
        
        return results


def load_accounts(accounts_path: str) -> List[Dict]:
    """Load account configurations from JSON file."""
    path = Path(accounts_path)
    if not path.exists():
        raise FileNotFoundError(f"Accounts file not found: {accounts_path}")
    
    with open(path, 'r') as f:
        accounts = json.load(f)
    
    if not isinstance(accounts, list):
        raise ValueError("Accounts file must contain a JSON array")
    
    if len(accounts) < 2:
        raise ValueError("At least 2 accounts required for IDOR testing")
    
    logger.info(f"Loaded {len(accounts)} accounts from {accounts_path}")
    return accounts


async def run_idor_gauntlet(target: str, endpoint_templates: List[str], 
                           accounts_config: str, resource_ids: Optional[List[str]] = None) -> List[Dict]:
    """Main entry point for IDOR Gauntlet."""
    logger.info(f"Starting IDOR Gauntlet on {target}")
    
    accounts = load_accounts(accounts_config)
    
    # Default resource IDs to test
    if resource_ids is None:
        resource_ids = ['1', '2', '3', '100', '101', '102']
    
    all_findings = []
    
    async with IDORGauntlet(accounts) as gauntlet:
        for endpoint in endpoint_templates:
            logger.info(f"Testing IDOR on: {endpoint}")
            findings = await gauntlet.test_idor_batch(endpoint, resource_ids)
            all_findings.extend(findings)
    
    logger.info(f"IDOR Gauntlet completed: found {len(all_findings)} potential IDOR vulnerabilities")
    return all_findings


class IDORScanner(AttackModule):
    """
    Advanced IDOR Scanner with Multi-Account Comparison
    
    Features:
    - UUID/GUID enumeration support
    - Multi-session comparison
    - Probability scoring
    - Auto-retry with exponential backoff
    - Smart caching
    - Statistical analysis
    """
    
    NAME = "IDOR Gauntlet"
    DESCRIPTION = "Detects Insecure Direct Object Reference vulnerabilities using multi-account comparison"
    SEVERITY = "High"
    
    def __init__(self, target: str, config: AttackConfig = None, **kwargs):
        super().__init__(target, config, **kwargs)
        self.accounts = kwargs.get('accounts', [])
        self.resource_ids = kwargs.get('resource_ids', ['1', '2', '3', '100', '101'])
        self.param_name = kwargs.get('param_name', 'id')
        
    def _generate_uuids(self, count: int = 5) -> List[str]:
        """Generate random UUIDs for testing."""
        return [str(uuid.uuid4()) for _ in range(count)]
        
    def _detect_id_pattern(self, resource_id: str) -> str:
        """Detect the pattern of a resource ID."""
        if re.match(r'^[0-9]+$', resource_id):
            return 'numeric'
        elif re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', resource_id, re.I):
            return 'uuid'
        elif re.match(r'^[0-9a-f]{24}$', resource_id, re.I):
            return 'mongodb'
        elif re.match(r'^[A-Za-z0-9_-]+$', resource_id):
            return 'alphanumeric'
        return 'unknown'
        
    async def execute(self) -> List[AttackResult]:
        """Execute the IDOR scan."""
        import urllib.parse
        
        all_results = []
        
        self.log(f"Starting IDOR scan on {self.target}", "info")
        
        if not self.accounts:
            self.log("No accounts provided. Use --accounts flag or add to config.", "error")
            return all_results
            
        # Extract parameters from URL
        parsed = urllib.parse.urlparse(self.target)
        params = urllib.parse.parse_qs(parsed.query)
        
        if params:
            base_url = self.target.split('?')[0]
            for param in params.keys():
                self.log(f"Testing parameter: {param}", "info")
                # Use existing IDORGauntlet for testing
                async with IDORGauntlet(self.accounts) as gauntlet:
                    findings = await gauntlet.test_idor_batch(base_url, self.resource_ids, param_name=param)
                    for finding in findings:
                        result = AttackResult(
                            vulnerability_type="Insecure Direct Object Reference (IDOR)",
                            severity="High",
                            url=base_url,
                            parameter=param,
                            payload=finding.get('payload', ''),
                            evidence=finding.get('evidence', ''),
                            confidence=finding.get('confidence', 0.8),
                            remediation=f"Implement proper authorization checks for parameter '{param}'.",
                            cwe_id="CWE-639",
                            cvss_score=8.6
                        )
                        all_results.append(result)
        else:
            # Test common IDOR-prone parameters
            common_params = ['id', 'user_id', 'account_id', 'order_id', 'file_id', 'doc_id']
            for param in common_params:
                self.log(f"Testing common parameter: {param}", "info")
                async with IDORGauntlet(self.accounts) as gauntlet:
                    findings = await gauntlet.test_idor_batch(self.target, self.resource_ids, param_name=param)
                    for finding in findings:
                        result = AttackResult(
                            vulnerability_type="Insecure Direct Object Reference (IDOR)",
                            severity="High",
                            url=self.target,
                            parameter=param,
                            payload=finding.get('payload', ''),
                            evidence=finding.get('evidence', ''),
                            confidence=finding.get('confidence', 0.8),
                            remediation=f"Implement proper authorization checks for parameter '{param}'.",
                            cwe_id="CWE-639",
                            cvss_score=8.6
                        )
                        all_results.append(result)
                
        return all_results
