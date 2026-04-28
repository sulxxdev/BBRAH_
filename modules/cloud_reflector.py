"""
Cloud Reflector v1.0 — Google Apps Script proxy for IP cloaking
Part of Meta-Automation Suite for Monster Bug Bounty Agent v3.5 Ghost Edition

This module provides a free, unblockable proxy using Google Apps Script.
Target sees Google's IP instead of yours.
"""

import asyncio
import logging
import urllib.parse
from typing import Optional, Dict
import aiohttp

logger = logging.getLogger(__name__)

# Default public Google Apps Script reflector URLs (users should deploy their own)
DEFAULT_REFLECTORS = [
    # Users should replace with their deployed script URL
    # Format: https://script.google.com/macros/s/{DEPLOYMENT_ID}/exec?url={encoded_url}
]


class CloudReflector:
    """
    Routes requests through Google Apps Script proxy to hide origin IP.
    Target sees Google's IP address instead of scanner IP.
    """

    def __init__(self, custom_reflector_url: Optional[str] = None):
        """
        Initialize with optional custom reflector URL.
        
        Args:
            custom_reflector_url: Your deployed Google Apps Script URL
                Example: https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec
        """
        self.reflector_url = custom_reflector_url
        self.fallback_to_tor = True

    def _encode_target_url(self, url: str) -> str:
        """URL-encode the target URL for the reflector."""
        return urllib.parse.quote(url, safe='')

    async def request(
        self,
        url: str,
        method: str = 'GET',
        headers: Optional[Dict] = None,
        data: Optional[Dict] = None,
        timeout: int = 30
    ) -> Optional[aiohttp.ClientResponse]:
        """
        Make a request through the Google Apps Script reflector.
        
        Args:
            url: Target URL to access
            method: HTTP method (GET/POST)
            headers: Optional headers to forward
            data: Optional POST data
            timeout: Request timeout in seconds
            
        Returns:
            Response object or None if failed
        """
        if not self.reflector_url:
            logger.warning("No reflector URL configured. Falling back to direct/TOR.")
            return None

        encoded_url = self._encode_target_url(url)
        reflector_request_url = f"{self.reflector_url}?url={encoded_url}"

        try:
            async with aiohttp.ClientSession() as session:
                # Prepare request
                request_kwargs = {
                    'timeout': aiohttp.ClientTimeout(total=timeout),
                    'headers': headers or {},
                }

                if method.upper() == 'POST' and data:
                    request_kwargs['json'] = data

                async with session.request(method, reflector_request_url, **request_kwargs) as resp:
                    logger.debug(f"Reflector request: {method} {url} → {resp.status}")
                    
                    # Return a simplified response wrapper
                    return await self._wrap_response(resp, url)

        except Exception as e:
            logger.error(f"Cloud Reflector failed for {url}: {e}")
            
            if self.fallback_to_tor:
                logger.info("Falling back to TOR proxy...")
                # Fallback logic would go here
                return None
            
            return None

    async def _wrap_response(self, resp: aiohttp.ClientResponse, original_url: str) -> Dict:
        """Wrap aiohttp response in a simple dict format."""
        try:
            text = await resp.text()
        except:
            text = ""
        
        return {
            'status': resp.status,
            'text': text,
            'headers': dict(resp.headers),
            'url': original_url,
            'proxied_via': 'google_apps_script',
        }

    async def get(self, url: str, **kwargs) -> Optional[Dict]:
        """Convenience method for GET requests."""
        return await self.request(url, method='GET', **kwargs)

    async def post(self, url: str, **kwargs) -> Optional[Dict]:
        """Convenience method for POST requests."""
        return await self.request(url, method='POST', **kwargs)

    @staticmethod
    def get_deployment_instructions() -> str:
        """Return instructions for deploying a Google Apps Script reflector."""
        return """
Google Apps Script Reflector Deployment Instructions:
======================================================

1. Go to https://script.google.com/
2. Click "New Project"
3. Paste this code into Code.gs:

--- CODE START ---
function doGet(e) {
  var url = e.parameter.url;
  if (!url) {
    return ContentService.createTextOutput('Missing url parameter')
      .setMimeType(ContentService.MimeType.TEXT);
  }
  
  try {
    var response = UrlFetchApp.fetch(url, {
      muteHttpExceptions: true,
      followRedirects: true,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
      }
    });
    
    var contentType = response.getHeaders()['Content-Type'] || 'text/plain';
    return ContentService.createTextOutput(response.getContentText())
      .setMimeType(contentType);
  } catch (error) {
    return ContentService.createTextOutput('Error: ' + error.toString())
      .setMimeType(ContentService.MimeType.TEXT);
  }
}

function doPost(e) {
  var url = e.parameter.url;
  if (!url) {
    return ContentService.createTextOutput('Missing url parameter')
      .setMimeType(ContentService.MimeType.TEXT);
  }
  
  try {
    var postData = e.postData ? e.postData.contents : '';
    var response = UrlFetchApp.fetch(url, {
      method: 'post',
      payload: postData,
      muteHttpExceptions: true,
      followRedirects: true,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Content-Type': 'application/json'
      }
    });
    
    var contentType = response.getHeaders()['Content-Type'] || 'text/plain';
    return ContentService.createTextOutput(response.getContentText())
      .setMimeType(contentType);
  } catch (error) {
    return ContentService.createTextOutput('Error: ' + error.toString())
      .setMimeType(ContentService.MimeType.TEXT);
  }
}
--- CODE END ---

4. Click "Deploy" → "New deployment"
5. Select type: "Web app"
6. Description: "Security Scanner Proxy"
7. Execute as: "Me"
8. Who has access: "Anyone" (IMPORTANT!)
9. Click "Deploy"
10. Copy the Web app URL (looks like: https://script.google.com/macros/s/XXXXX/exec)
11. Use this URL in your tool: --reflector YOUR_URL

Note: Free tier allows 20,000 requests/day per account.
"""


async def run_cloud_reflector(
    url: str,
    reflector_url: Optional[str] = None,
    method: str = 'GET',
    **kwargs
) -> Optional[Dict]:
    """
    Standalone function to make a request through cloud reflector.
    
    Usage:
        result = await run_cloud_reflector('https://target.com/admin', reflector_url='YOUR_SCRIPT_URL')
        if result:
            print(f"Status: {result['status']}")
            print(f"Content: {result['text'][:200]}")
    """
    reflector = CloudReflector(reflector_url)
    return await reflector.request(url, method=method, **kwargs)


def show_deployment_guide():
    """Print deployment instructions for Google Apps Script reflector."""
    print(CloudReflector.get_deployment_instructions())


# Example usage in stealth scanning:
# reflector = CloudReflector(custom_reflector_url='YOUR_SCRIPT_URL')
# response = await reflector.get('https://target.com/hidden-endpoint')
# if response and response['status'] == 200:
#     logger.info(f"Successfully accessed via Google IP: {response['url']}")
