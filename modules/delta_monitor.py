"""
Delta Monitor - Continuous reconnaissance with change detection
Periodic micro-recon (PHASE 2/3) that compares subdomains and JS file hashes against baseline
"""

import asyncio
import aiohttp
import json
import hashlib
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Set, Optional
import sys

logger = logging.getLogger(__name__)

class DeltaMonitor:
    """Continuous reconnaissance with change detection."""

    def __init__(self, target: str, baseline_file: Optional[Path] = None):
        self.target = target
        self.baseline_file = baseline_file or Path(f"baseline_{target.replace('.', '_')}.json")
        self.baseline = self._load_baseline()

    def _load_baseline(self) -> Dict:
        if self.baseline_file.exists():
            try:
                with open(self.baseline_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError) as e:
                logger.warning(f"Could not load baseline: {e}, starting fresh")
        return {"subdomains": [], "js_hashes": {}, "last_check": None}

    def _save_baseline(self):
        self.baseline["last_check"] = datetime.now().isoformat()
        with open(self.baseline_file, 'w') as f:
            json.dump(self.baseline, f, indent=2)
        logger.info(f"Baseline saved to {self.baseline_file}")

    async def _fetch_subdomains(self) -> Set[str]:
        """Fetch subdomains using existing subdomain_enum module."""
        try:
            from modules.subdomain_enum import enumerate_subdomains
            results = await enumerate_subdomains(self.target)
            return set(results.get("subdomains", []))
        except Exception as e:
            logger.error(f"Subdomain enumeration failed: {e}")
            return set()

    async def _get_js_urls(self) -> List[str]:
        """Get JavaScript URLs from the target homepage."""
        js_urls = []
        try:
            async with aiohttp.ClientSession() as sess:
                for protocol in ['https', 'http']:
                    try:
                        url = f"{protocol}://{self.target}"
                        async with sess.get(url, timeout=10, allow_redirects=True) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                # Extract JS file URLs
                                import re
                                js_patterns = [
                                    r'src=["\']([^"\']*\.js[^"\']*)["\']',
                                    r'["\']([^"\']*\/[^"\']*\.js[^"\']*)["\']',
                                ]
                                for pattern in js_patterns:
                                    matches = re.findall(pattern, text)
                                    for match in matches:
                                        if match.startswith('http'):
                                            js_urls.append(match)
                                        elif match.startswith('//'):
                                            js_urls.append(f"https:{match}")
                                        elif match.startswith('/'):
                                            js_urls.append(f"{protocol}://{self.target}{match}")
                                        else:
                                            js_urls.append(f"{protocol}://{self.target}/{match}")
                                break
                    except Exception as e:
                        logger.debug(f"Failed to fetch {url}: {e}")
                        continue
        except Exception as e:
            logger.error(f"JS URL extraction failed: {e}")
        
        return list(set(js_urls))[:50]  # Limit to 50 JS files

    async def _hash_js_files(self, js_urls: List[str]) -> Dict[str, str]:
        """Calculate SHA256 hashes of JavaScript files."""
        hashes = {}
        async with aiohttp.ClientSession() as sess:
            for url in js_urls:
                try:
                    async with sess.get(url, timeout=10) as resp:
                        if resp.status == 200:
                            content = await resp.read()
                            hashes[url] = hashlib.sha256(content).hexdigest()
                except Exception as e:
                    logger.debug(f"Failed to hash {url}: {e}")
                    continue
        return hashes

    async def micro_recon(self) -> Dict:
        """Run PHASE 2 subdomain + JS hash check."""
        logger.info(f"Delta monitor running for {self.target}")
        
        changes = {
            'new_subdomains': [],
            'changed_js': [],
            'timestamp': datetime.now().isoformat()
        }
        
        # Check subdomains
        new_subdomains = await self._fetch_subdomains()
        old_subdomains = set(self.baseline.get("subdomains", []))
        added_subdomains = new_subdomains - old_subdomains
        
        if added_subdomains:
            changes['new_subdomains'] = list(added_subdomains)
            logger.warning(f"NEW SUBDOMAINS DETECTED: {added_subdomains}")
            self._trigger_full_scan(added_subdomains, scan_type='subdomain')

        # Check JS files
        js_urls = await self._get_js_urls()
        new_hashes = await self._hash_js_files(js_urls)
        old_hashes = self.baseline.get("js_hashes", {})
        
        changed_js = {}
        for url, new_hash in new_hashes.items():
            old_hash = old_hashes.get(url)
            if old_hash is None:
                logger.info(f"New JS file detected: {url}")
                changed_js[url] = {'type': 'new', 'hash': new_hash}
            elif old_hash != new_hash:
                logger.warning(f"JS CHANGED: {url}")
                changed_js[url] = {'type': 'modified', 'old_hash': old_hash, 'new_hash': new_hash}
        
        if changed_js:
            changes['changed_js'] = changed_js
            self._trigger_full_scan(set(changed_js.keys()), scan_type='js_change')

        # Update baseline
        self.baseline["subdomains"] = list(new_subdomains)
        self.baseline["js_hashes"].update(new_hashes)
        self._save_baseline()
        
        return changes

    def _trigger_full_scan(self, new_assets: Set[str], scan_type: str = 'unknown'):
        """Start a full bughunt on new targets."""
        import subprocess
        
        cli_path = Path(__file__).parent.parent / "cli.py"
        python_exe = sys.executable
        
        for asset in new_assets:
            if scan_type == 'subdomain':
                cmd = [python_exe, str(cli_path), "bughunt", asset, "--profile", "stealth"]
            elif scan_type == 'js_change':
                cmd = [python_exe, str(cli_path), "bughunt", self.target, "--profile", "stealth", "--focus", "js"]
            else:
                cmd = [python_exe, str(cli_path), "bughunt", asset, "--profile", "stealth"]
            
            logger.info(f"Triggering full scan: {' '.join(cmd)}")
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as e:
                logger.error(f"Failed to trigger scan: {e}")

    async def run_loop(self, interval_hours: int = 4):
        """Run continuous monitoring loop."""
        logger.info(f"Starting delta monitor loop for {self.target} (interval: {interval_hours}h)")
        iteration = 0
        
        while True:
            iteration += 1
            logger.info(f"=== Delta Monitor Iteration {iteration} ===")
            
            try:
                changes = await self.micro_recon()
                
                if changes['new_subdomains'] or changes['changed_js']:
                    logger.warning(f"Changes detected! New subdomains: {len(changes['new_subdomains'])}, Changed JS: {len(changes['changed_js'])}")
                else:
                    logger.info("No changes detected")
                    
            except Exception as e:
                logger.error(f"Monitor iteration failed: {e}")
            
            sleep_seconds = interval_hours * 3600
            logger.info(f"Sleeping for {interval_hours} hours...")
            await asyncio.sleep(sleep_seconds)


async def run_delta_monitor(target: str, interval_hours: int = 4, iterations: Optional[int] = None):
    """Main entry point for Delta Monitor."""
    monitor = DeltaMonitor(target)
    
    if iterations:
        # Run specific number of iterations
        for i in range(iterations):
            logger.info(f"Running iteration {i+1}/{iterations}")
            await monitor.micro_recon()
            if i < iterations - 1:
                await asyncio.sleep(interval_hours * 3600)
    else:
        # Run continuously
        await monitor.run_loop(interval_hours)
    
    return monitor.baseline
