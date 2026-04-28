"""
Shadow DOM Crawler v1.0 — Playwright stealth crawler with computed CSS honeypot evasion
Part of Meta-Automation Suite for Monster Bug Bounty Agent v3.5 Ghost Edition
"""

import asyncio
import logging
from typing import List, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

# Full stealth JavaScript to evade 2026 bot detectors
STEALTH_JS = """
// Pass the Javascript World
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
window.chrome = {runtime: {}};
Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3]});
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
Object.defineProperty(navigator, 'hardwareConcurrency', {get: () => 8});
Object.defineProperty(navigator, 'deviceMemory', {get: () => 8});

// Mock permissions
const originalQuery = window.navigator.permissions.query;
window.navigator.permissions.query = (parameters) => (
    parameters.name === 'notifications' ?
        Promise.resolve({ state: Notification.permission }) :
        originalQuery(parameters)
);

// Mock WebGL
const getParameter = WebGLRenderingContext.getParameter;
WebGLRenderingContext.prototype.getParameter = function(parameter) {
    if (parameter === 37445) {
        return 'Intel Inc.';
    }
    if (parameter === 37446) {
        return 'Intel Iris OpenGL Engine';
    }
    return getParameter.call(this, parameter);
};

// Remove automation flags
delete navigator.__proto__.webdriver;

// Mock connection
Object.defineProperty(navigator, 'connection', {
    get: () => ({
        effectiveType: '4g',
        rtt: 50,
        downlink: 10,
        saveData: false
    })
});
"""


class ShadowCrawler:
    """
    Playwright-based stealth crawler that evades modern bot detection.
    Uses computed CSS analysis to filter honeypot links.
    """

    def __init__(self, headless: bool = True, user_agent: Optional[str] = None):
        self.headless = headless
        self.user_agent = user_agent or (
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
            '(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
        )

    async def crawl(self, url: str, timeout: int = 30000) -> List[str]:
        """
        Crawl a URL and return safe (non-honeypot) links.
        Uses computed style analysis to detect hidden traps.
        """
        try:
            from playwright.async_api import async_playwright
            
            async with async_playwright() as p:
                # Launch with anti-detection flags
                browser = await p.chromium.launch(
                    headless=self.headless,
                    args=[
                        '--disable-blink-features=AutomationControlled',
                        '--no-sandbox',
                        '--disable-dev-shm-usage',
                        '--disable-web-security',
                        '--disable-features=IsolateOrigins,site-per-process'
                    ]
                )

                # Create context with realistic fingerprint
                context = await browser.new_context(
                    user_agent=self.user_agent,
                    viewport={'width': 1366, 'height': 768},
                    extra_http_headers={
                        'sec-ch-ua': '"Chromium";v="124", "Not(A:Brand";v="24", "Google Chrome";v="124"',
                        'sec-ch-ua-mobile': '?0',
                        'sec-ch-ua-platform': '"Windows"',
                        'accept-language': 'en-US,en;q=0.9',
                        'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                    },
                    color_scheme='light',
                    timezone_id='America/New_York',
                    locale='en-US',
                )

                # Inject stealth scripts
                await context.add_init_script(STEALTH_JS)

                page = await context.new_page()
                
                # Navigate with wait for network idle
                await page.goto(url, wait_until='networkidle', timeout=timeout)
                
                # Wait for dynamic content
                await page.wait_for_timeout(2000)

                # Extract links using computed styles (honeypot detection)
                safe_links = await page.evaluate('''
                    () => {
                        const links = Array.from(document.querySelectorAll('a[href]'));
                        return links.filter(el => {
                            // Check if element is actually visible
                            const rect = el.getBoundingClientRect();
                            const style = window.getComputedStyle(el);
                            
                            // Filter honeypots
                            if (rect.width === 0 || rect.height === 0) return false;
                            if (style.opacity === '0') return false;
                            if (style.visibility === 'hidden') return false;
                            if (style.display === 'none') return false;
                            
                            // Check for color camouflage (white on white)
                            const color = style.color;
                            const bg = style.backgroundColor;
                            if (color === 'rgb(255, 255, 255)' && bg === 'rgb(255, 255, 255)') return false;
                            if (color === 'rgba(255, 255, 255, 0)' || style.color.includes('transparent')) return false;
                            
                            // Check parent visibility
                            let parent = el.parentElement;
                            while (parent) {
                                const parentStyle = window.getComputedStyle(parent);
                                if (parentStyle.display === 'none' || 
                                    parentStyle.visibility === 'hidden' ||
                                    parentStyle.opacity === '0') {
                                    return false;
                                }
                                parent = parent.parentElement;
                            }
                            
                            return true;
                        }).map(el => {
                            try {
                                return new URL(el.href, window.location.href).href;
                            } catch (e) {
                                return null;
                            }
                        }).filter(href => href !== null);
                    }
                ''')

                await browser.close()
                
                logger.info(f"ShadowCrawler found {len(safe_links)} safe links on {url}")
                return list(set(safe_links))  # Deduplicate

        except ImportError:
            logger.error("Playwright not installed. Run: playwright install")
            return []
        except Exception as e:
            logger.error(f"ShadowCrawler failed on {url}: {e}")
            return []


async def run_shadow_crawler(url: str, headless: bool = True) -> List[str]:
    """
    Standalone function to run shadow crawler.
    Usage: links = await run_shadow_crawler('https://target.com')
    """
    crawler = ShadowCrawler(headless=headless)
    return await crawler.crawl(url)


# Example usage in PHASE 3f (API/SPA probing):
# safe_links = await run_shadow_crawler(target_url)
# api_endpoints = [link for link in safe_links if '/api/' in link]
